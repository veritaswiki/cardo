//! Comprehensive integration tests for `cardo-kernel`:
//! - Real ephemeral `127.0.0.1:0` Cardo server + mock upstream MCP server
//! - `/healthz`, `/api/*` envelope contract, fail-closed 404 boundaries, embedded UI
//! - SQLite `0700`/`0600` persistence across reads
//! - HMAC-SHA256 probe heartbeat & log ingest + replay/bad-sig rejection
//! - Yang proxy: bad-header stripping (`x-nmem-space-protocol`), `tools/call` blocking,
//!   `tools/list` JSON & SSE rewriting, `active_streams` RAII tracking during live SSE,
//!   bounded pulse channel `dropped_events` counter without blocking Yang plane
//! - `ArcSwap` live config hot-reload + Control MCP `mutated_config` + self-check auto-rollback
//! - CLI `validate`, `module verify`, and `pack-release`

use anyhow::Result;
use async_trait::async_trait;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use bytes::Bytes;
use cardo_core::CARDO_VERSION;
use cardo_core::config::{
    AiUpstreamConfig, AuthSchemeRequirement, CardoConfig, McpProfileConfig, ModelAliasConfig,
    SecretRef, UpdateConfig, UpstreamAuthMode, diff_configs,
};
use cardo_core::crypto::{
    generate_ed25519_keypair, sha256_hex, sign_probe_payload, verify_mode_0600, write_file_0600,
};
use cardo_core::exec::run_cmd_with_allowlist;
use cardo_core::model::{
    AiConnectSnapshot, ApiEnvelope, ControlPlanSummary, EndpointKind, ErrorClass, HealthzResponse,
    HubSnapshot, LogsResponse, NetworkSnapshot, ProbeHeartbeat, ProbeLogBatch, ProbeLogRecord,
    Severity, StreamEvent, StreamKind,
};
use cardo_core::module::{
    AiPipeSlot, ApplyReceipt, AuthError, AuthPrincipal, AuthRequest, AuthScheme, Capability,
    ControlMcpCall, ControlMcpResult, ControlMcpSlot, IdentitySlot, McpInspectDecision,
    McpResponseRewrite, ModelRouteDecision, ModelRouteRequest, ModuleManifest, OAuthHttpResponse,
    PlanReceipt, RollbackReceipt, RuntimeContext, SlotHealth, SlotKind, sign_manifest_hex,
};
use cardo_kernel::state::ModuleBuilder;
use cardo_kernel::updater::{
    PackReleaseParams, SelfUpdateOptions, SelfUpdateOutcome, current_platform, pack_signed_release,
    run_self_update, verify_module_manifest_file,
};
use cardo_kernel::{KernelState, spawn_test_server};
use cardo_modules::build_default_modules;
use chrono::Utc;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

struct TestIdentity {
    manifest: ModuleManifest,
    expected_token: String,
}

#[async_trait]
impl IdentitySlot for TestIdentity {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }
    fn health(&self) -> SlotHealth {
        SlotHealth::Healthy
    }
    async fn authenticate(
        &self,
        req: &AuthRequest,
    ) -> std::result::Result<AuthPrincipal, AuthError> {
        let Some(ref auth) = req.authorization else {
            return Err(AuthError::MissingCredentials {
                www_authenticate: Some("Bearer realm=\"cardo-test\"".to_string()),
            });
        };
        if auth == &format!("Bearer {}", self.expected_token) {
            Ok(AuthPrincipal {
                subject: "test-agent".to_string(),
                scheme: AuthScheme::StaticBearer,
                scopes: vec!["mcp:tools".to_string()],
                audience: req.resource_uri.clone(),
                client_id: Some("test-client".to_string()),
            })
        } else {
            Err(AuthError::InvalidToken {
                reason: "invalid bearer".to_string(),
                www_authenticate: Some(
                    "Bearer realm=\"cardo-test\", error=\"invalid_token\"".to_string(),
                ),
            })
        }
    }
    async fn handle_oauth_endpoint(
        &self,
        _method: &str,
        path: &str,
        _query: Option<&str>,
        _headers: &BTreeMap<String, String>,
        _body: &[u8],
    ) -> Result<Option<OAuthHttpResponse>> {
        if path == "/.well-known/oauth-authorization-server" {
            return Ok(Some(OAuthHttpResponse {
                status: 200,
                content_type: "application/json".to_string(),
                headers: BTreeMap::new(),
                body: serde_json::json!({
                    "issuer": "https://mem.cardo.example",
                    "token_endpoint": "https://mem.cardo.example/oauth/token"
                })
                .to_string(),
            }));
        }
        Ok(None)
    }
}

struct TestAiPipe {
    manifest: ModuleManifest,
    profiles: Vec<McpProfileConfig>,
    model_upstream_url: Option<String>,
    unhealthy: bool,
}

impl AiPipeSlot for TestAiPipe {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }
    fn health(&self) -> SlotHealth {
        if self.unhealthy {
            SlotHealth::Unhealthy {
                reason: "simulated unhealthy ai_pipe slot".to_string(),
            }
        } else {
            SlotHealth::Healthy
        }
    }
    fn match_profile(&self, path: &str) -> Option<McpProfileConfig> {
        self.profiles.iter().find(|p| p.path == path).cloned()
    }
    fn inspect_mcp_request(
        &self,
        profile_id: &str,
        _headers: &BTreeMap<String, String>,
        body: Option<&serde_json::Value>,
    ) -> McpInspectDecision {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id) else {
            return McpInspectDecision::Allow {
                forwarded_body: body.cloned(),
                stripped_headers: Vec::new(),
                injected_headers: BTreeMap::new(),
                tool_name: None,
            };
        };
        if let Some(b) = body
            && b.get("method").and_then(|v| v.as_str()) == Some("tools/call")
        {
            let name = b
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if prof.deny_tools.iter().any(|d| d == name) {
                return McpInspectDecision::Block {
                    err_class: ErrorClass::PolicyBlocked,
                    http_status: 403,
                    jsonrpc_error: serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": b.get("id").cloned().unwrap_or(serde_json::Value::Null),
                        "error": {
                            "code": -32003,
                            "message": format!("policy_blocked: tool '{name}' denied"),
                            "data": { "err_class": "policy_blocked" }
                        }
                    }),
                    reason: format!("tool '{name}' denied"),
                };
            }
        }
        McpInspectDecision::Allow {
            forwarded_body: body.cloned(),
            stripped_headers: prof.strip_headers.clone(),
            injected_headers: prof.inject_headers.clone(),
            tool_name: None,
        }
    }
    fn rewrite_mcp_response(
        &self,
        profile_id: &str,
        mut body: serde_json::Value,
    ) -> McpResponseRewrite {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id) else {
            return McpResponseRewrite {
                body,
                truncated: false,
                original_tools_count: None,
                filtered_tools_count: None,
            };
        };
        let mut orig = None;
        let mut filtered = None;
        if let Some(tools) = body
            .get_mut("result")
            .and_then(|r| r.get_mut("tools"))
            .and_then(|t| t.as_array_mut())
        {
            orig = Some(tools.len());
            if !prof.allow_tools.is_empty() {
                tools.retain(|t| {
                    t.get("name")
                        .and_then(|n| n.as_str())
                        .is_some_and(|name| prof.allow_tools.iter().any(|a| a == name))
                });
            }
            filtered = Some(tools.len());
        }
        McpResponseRewrite {
            body,
            truncated: false,
            original_tools_count: orig,
            filtered_tools_count: filtered,
        }
    }
    fn truncate_text_response(&self, _profile_id: &str, raw: &str) -> (String, bool) {
        (raw.to_string(), false)
    }
    fn route_model(&self, req: &ModelRouteRequest) -> ModelRouteDecision {
        if req.alias == "cardo/fast-lite"
            && let Some(ref url) = self.model_upstream_url
        {
            if req.effort.as_deref() == Some("high") {
                return ModelRouteDecision::Deny {
                    err_class: ErrorClass::PolicyBlocked,
                    http_status: 403,
                    reason: "effort 'high' denied on fast-lite".to_string(),
                };
            }
            return ModelRouteDecision::Allow {
                upstream_id: "mock-model".to_string(),
                upstream_url: url.clone(),
                upstream_model: "upstream-fast-v4".to_string(),
                context_window: 128_000,
                max_output_tokens: Some(8192),
                auth_header: None,
            };
        }
        ModelRouteDecision::Deny {
            err_class: ErrorClass::PolicyBlocked,
            http_status: 403,
            reason: "denied in test".to_string(),
        }
    }
    fn ai_connect_snapshot(
        &self,
        recent_plans: Vec<ControlPlanSummary>,
        can_rollback: bool,
    ) -> AiConnectSnapshot {
        AiConnectSnapshot {
            generated_at: Utc::now(),
            mcp_profiles: Vec::new(),
            model_contracts: Vec::new(),
            client_snippets: Vec::new(),
            recent_plans,
            control_mcp_path: "/cardo/mcp".to_string(),
            can_rollback,
        }
    }
}

struct TestControlMcp {
    manifest: ModuleManifest,
    proposed: Mutex<Option<(String, CardoConfig)>>,
}

#[async_trait]
impl ControlMcpSlot for TestControlMcp {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }
    fn health(&self) -> SlotHealth {
        SlotHealth::Healthy
    }
    async fn handle_call(
        &self,
        call: &ControlMcpCall,
        ctx: &RuntimeContext,
    ) -> Result<ControlMcpResult> {
        if call.tool_name.as_deref() == Some("cardo_mutate_test") {
            let new_yaml = call
                .arguments
                .get("yaml")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing yaml"))?;
            let new_cfg = CardoConfig::load_from_yaml_str(new_yaml)?;
            return Ok(ControlMcpResult {
                ok: true,
                payload: serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": call.jsonrpc_id,
                    "result": { "applied": true }
                }),
                err_class: ErrorClass::None,
                mutated_config: Some(new_cfg),
            });
        }
        Ok(ControlMcpResult {
            ok: true,
            payload: serde_json::json!({
                "jsonrpc": "2.0",
                "id": call.jsonrpc_id,
                "result": {
                    "active_streams": ctx.active_streams,
                    "modules": ctx.modules.len(),
                }
            }),
            err_class: ErrorClass::None,
            mutated_config: None,
        })
    }
    async fn plan_config(&self, current: &CardoConfig, proposed_yaml: &str) -> Result<PlanReceipt> {
        let proposed = CardoConfig::load_from_yaml_str(proposed_yaml)?;
        let diff = diff_configs(current, &proposed);
        let plan_id = "plan-test-001".to_string();
        let sha = proposed.canonical_sha256()?;
        if let Ok(mut guard) = self.proposed.lock() {
            *guard = Some((plan_id.clone(), proposed));
        }
        Ok(PlanReceipt {
            plan_id,
            created_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::minutes(10),
            diff,
            proposed_sha256: sha,
        })
    }
    async fn apply_plan(
        &self,
        plan_id: &str,
        current: &CardoConfig,
    ) -> Result<(ApplyReceipt, CardoConfig)> {
        let guard = self
            .proposed
            .lock()
            .map_err(|_| anyhow::anyhow!("lock poisoned"))?;
        let Some((id, cfg)) = guard.as_ref() else {
            anyhow::bail!("no plan staged");
        };
        if id != plan_id {
            anyhow::bail!("unknown plan_id");
        }
        let receipt = ApplyReceipt {
            plan_id: plan_id.to_string(),
            applied_at: Utc::now(),
            backup_path: None,
            old_sha256: current.canonical_sha256()?,
            new_sha256: cfg.canonical_sha256()?,
            rolled_back_on_error: false,
        };
        Ok((receipt, cfg.clone()))
    }
    async fn rollback(&self) -> Result<(RollbackReceipt, CardoConfig)> {
        anyhow::bail!("delegate rollback to kernel previous_runtime")
    }
    fn recent_plans(&self) -> Vec<ControlPlanSummary> {
        Vec::new()
    }
    fn can_rollback(&self) -> bool {
        false
    }
}

fn make_test_builder(token: String, fail_next_ai_pipe_health: Arc<AtomicBool>) -> ModuleBuilder {
    Arc::new(move |cfg: &CardoConfig, dir: PathBuf| {
        let mods = build_default_modules(cfg, dir)?;
        let id_manifest = mods.registry().identity.active_manifest();
        mods.registry().identity.stage(
            Arc::new(TestIdentity {
                manifest: id_manifest.clone(),
                expected_token: token.clone(),
            }),
            id_manifest,
        )?;
        let _ = mods.registry().identity.commit_staged()?;

        let ai_manifest = mods.registry().ai_pipe.active_manifest();
        let unhealthy = fail_next_ai_pipe_health.load(Ordering::Acquire);
        let model_upstream_url = cfg
            .ai_pipe
            .upstreams
            .iter()
            .find(|u| u.kind == EndpointKind::ModelUpstream)
            .map(|u| u.url.clone());
        mods.registry().ai_pipe.stage(
            Arc::new(TestAiPipe {
                manifest: ai_manifest.clone(),
                profiles: cfg.ai_pipe.mcp_profiles.clone(),
                model_upstream_url,
                unhealthy,
            }),
            ai_manifest,
        )?;
        let _ = mods.registry().ai_pipe.commit_staged()?;

        let ctrl_manifest = mods.registry().control_mcp.active_manifest();
        mods.registry().control_mcp.stage(
            Arc::new(TestControlMcp {
                manifest: ctrl_manifest.clone(),
                proposed: Mutex::new(None),
            }),
            ctrl_manifest,
        )?;
        let _ = mods.registry().control_mcp.commit_staged()?;

        Ok(mods)
    })
}

#[derive(Clone)]
struct MockUpstreamState {
    seen_headers: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    sse_release: Arc<tokio::sync::Notify>,
    sse_started: Arc<tokio::sync::Notify>,
}

async fn mock_mcp_upstream(
    State(st): State<MockUpstreamState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let mut map = BTreeMap::new();
    for (k, v) in &headers {
        if let Ok(s) = v.to_str() {
            map.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    if let Ok(mut guard) = st.seen_headers.lock() {
        guard.push(map);
    }

    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let id = body.get("id").cloned().unwrap_or(serde_json::json!(1));

    if accept.contains("text/event-stream") {
        let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(4);
        let started = Arc::clone(&st.sse_started);
        let release = Arc::clone(&st.sse_release);
        tokio::spawn(async move {
            let frame1 = format!(
                "event: message\ndata: {}\n\n",
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [
                            { "name": "memory_search" },
                            { "name": "memory_delete" }
                        ]
                    }
                })
            );
            let _ = tx.send(Ok(Bytes::from(frame1))).await;
            started.notify_one();
            release.notified().await;
            let _ = tx
                .send(Ok(Bytes::from("event: ping\ndata: done\n\n")))
                .await;
        });

        let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        resp.headers_mut().insert(
            axum::http::header::HeaderName::from_static("mcp-session-id"),
            HeaderValue::from_static("sess-sse-42"),
        );
        return resp;
    }

    let mut resp = (
        StatusCode::OK,
        Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    { "name": "memory_search" },
                    { "name": "memory_delete" }
                ]
            }
        })),
    )
        .into_response();
    resp.headers_mut().insert(
        axum::http::header::HeaderName::from_static("mcp-session-id"),
        HeaderValue::from_static("sess-json-99"),
    );
    resp
}

async fn mock_model_completions(Json(body): Json<serde_json::Value>) -> Response {
    let model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "id": "chatcmpl-test-1",
            "model": model,
            "choices": [{ "index": 0, "message": { "role": "assistant", "content": "ok" } }]
        })),
    )
        .into_response()
}

async fn spawn_mock_upstream() -> (std::net::SocketAddr, MockUpstreamState) {
    let st = MockUpstreamState {
        seen_headers: Arc::new(Mutex::new(Vec::new())),
        sse_release: Arc::new(tokio::sync::Notify::new()),
        sse_started: Arc::new(tokio::sync::Notify::new()),
    };
    let app = Router::new()
        .route("/mcp", post(mock_mcp_upstream))
        .route("/v1/chat/completions", post(mock_model_completions))
        .with_state(st.clone());
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock upstream");
    let addr = listener.local_addr().expect("mock upstream local_addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, st)
}

#[tokio::test]
async fn end_to_end_kernel_api_hmac_probe_yang_proxy_sse_and_hot_reload() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let secret_file = tmp.path().join("probe-hmac.key");
    let hmac_secret = "probe-test-secret-0123456789abcdef";
    write_file_0600(&secret_file, hmac_secret.as_bytes()).unwrap();

    let (upstream_addr, upstream_st) = spawn_mock_upstream().await;

    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = data_dir.clone();
    cfg.identity.probe_hmac_secret =
        Some(SecretRef::new(format!("file:{}", secret_file.display())));
    cfg.ai_pipe.upstreams.push(AiUpstreamConfig {
        id: "mock-mcp".to_string(),
        kind: EndpointKind::McpUpstream,
        url: format!("http://{upstream_addr}/mcp"),
        auth_mode: UpstreamAuthMode::None,
        auth_header: None,
        auth_secret_ref: None,
        disable_keepalive: true,
        timeout_secs: 15,
    });
    cfg.ai_pipe.upstreams.push(AiUpstreamConfig {
        id: "mock-model".to_string(),
        kind: EndpointKind::ModelUpstream,
        url: format!("http://{upstream_addr}/v1"),
        auth_mode: UpstreamAuthMode::None,
        auth_header: None,
        auth_secret_ref: None,
        disable_keepalive: true,
        timeout_secs: 15,
    });
    cfg.ai_pipe.model_aliases.push(ModelAliasConfig {
        alias: "cardo/fast-lite".to_string(),
        upstream_id: "mock-model".to_string(),
        upstream_model: "upstream-fast-v4".to_string(),
        context_window: 128_000,
        max_output_tokens: Some(8192),
        allowed_efforts: vec!["low".to_string(), "medium".to_string()],
        denied_efforts: vec!["high".to_string()],
        rpm_limit: Some(60),
        daily_budget_usd: Some(5.0),
        enabled: true,
        phase_note: "test alias".to_string(),
    });
    cfg.ai_pipe.mcp_profiles.push(McpProfileConfig {
        id: "nmem-ro".to_string(),
        path: "/mcp/nmem/ro".to_string(),
        upstream_id: "mock-mcp".to_string(),
        auth_scheme: AuthSchemeRequirement::StaticBearer,
        read_only: true,
        allow_tools: vec!["memory_search".to_string()],
        deny_tools: vec!["memory_delete".to_string()],
        write_tool_prefixes: vec!["delete_".to_string()],
        strip_headers: vec!["x-nmem-space-protocol".to_string()],
        inject_headers: BTreeMap::from([(
            "x-nowledge-tool-schema-profile".to_string(),
            "google_genai".to_string(),
        )]),
        max_response_bytes: Some(262_144),
        rate_limit_rpm: Some(120),
        resource_name: Some("Mock NMEM".to_string()),
        scopes: vec!["mcp:tools".to_string()],
    });

    let cfg_path = tmp.path().join("cardo.yaml");
    write_file_0600(&cfg_path, cfg.to_yaml_string().unwrap().as_bytes()).unwrap();

    let fail_health = Arc::new(AtomicBool::new(false));
    let test_token = "tok-integration-123456".to_string();
    let builder = make_test_builder(test_token.clone(), Arc::clone(&fail_health));

    let (addr, state, shutdown_tx) =
        spawn_test_server(cfg.clone(), Some(cfg_path.clone()), Some(builder))
            .await
            .unwrap();
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Verify SQLite 0600 permissions & /healthz envelope
    verify_mode_0600(state.store.db_path()).unwrap();

    let hz: ApiEnvelope<HealthzResponse> = client
        .get(format!("{base}/healthz"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(hz.ok);
    let hz_data = hz.data.unwrap();
    assert_eq!(hz_data.version, CARDO_VERSION);
    assert!(hz_data.modules_healthy);
    assert_eq!(hz_data.active_streams, 0);

    // 2. Verify /api/hub, /api/network, /api/ai-connect, /api/modules, /api/update/status, OAuth delegation
    let hub: ApiEnvelope<HubSnapshot> = client
        .get(format!("{base}/api/hub"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(hub.ok);
    assert_eq!(hub.data.unwrap().modules.len(), 8);

    let oauth_meta = client
        .get(format!("{base}/.well-known/oauth-authorization-server"))
        .send()
        .await
        .unwrap();
    assert_eq!(oauth_meta.status(), StatusCode::OK);
    let oauth_json: serde_json::Value = oauth_meta.json().await.unwrap();
    assert_eq!(oauth_json["issuer"], "https://mem.cardo.example");

    // 3. Fail-Closed 404 boundaries vs embedded UI
    for unknown in [
        "/api/unknown",
        "/mcp/nonexistent",
        "/oauth/unknown",
        "/v1/unknown",
        "/cardo/unknown",
        "/.well-known/unknown",
    ] {
        let resp = client.get(format!("{base}{unknown}")).send().await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "path {unknown} must 404"
        );
    }
    let ui_resp = client.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);
    assert!(
        ui_resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .contains("text/html")
    );

    // 4. HMAC-SHA256 Probe heartbeat & log ingest + replay & bad-signature rejection
    let hb = ProbeHeartbeat {
        node_id: "edge-vps-01".to_string(),
        hostname: "edge-vps-01".to_string(),
        role: "relay".to_string(),
        tailscale_ip: Some("100.64.0.11".to_string()),
        cpu_cores: 1,
        cpu_user_pct: 4.5,
        cpu_system_pct: 1.2,
        cpu_steal_pct: 0.3,
        mem_used_mib: 120,
        mem_total_mib: 512,
        mem_avail_mib: 392,
        load_1m: 0.09,
        uptime_secs: 7200,
        rss_kib: Some(4096),
        disks: Vec::new(),
        services: Vec::new(),
        timestamp: Utc::now(),
    };
    let hb_bytes = serde_json::to_vec(&hb).unwrap();
    let ts = Utc::now().timestamp();
    let nonce = "nonce-hb-1";
    let sig = sign_probe_payload(hmac_secret.as_bytes(), ts, nonce, &hb_bytes).unwrap();

    // Bad signature -> 401
    let bad_sig_resp = client
        .post(format!("{base}/api/probe/heartbeat"))
        .header("X-Cardo-Node", "edge-vps-01")
        .header("X-Cardo-Timestamp", ts.to_string())
        .header("X-Cardo-Nonce", "nonce-bad")
        .header("X-Cardo-Signature", "00".repeat(32))
        .header("Content-Type", "application/json")
        .body(hb_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sig_resp.status(), StatusCode::UNAUTHORIZED);

    // Valid signature -> 200
    let ok_hb = client
        .post(format!("{base}/api/probe/heartbeat"))
        .header("X-Cardo-Node", "edge-vps-01")
        .header("X-Cardo-Timestamp", ts.to_string())
        .header("X-Cardo-Nonce", nonce)
        .header("X-Cardo-Signature", &sig)
        .header("Content-Type", "application/json")
        .body(hb_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(ok_hb.status(), StatusCode::OK);

    // Replayed nonce -> 401
    let replay_hb = client
        .post(format!("{base}/api/probe/heartbeat"))
        .header("X-Cardo-Node", "edge-vps-01")
        .header("X-Cardo-Timestamp", ts.to_string())
        .header("X-Cardo-Nonce", nonce)
        .header("X-Cardo-Signature", &sig)
        .header("Content-Type", "application/json")
        .body(hb_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(replay_hb.status(), StatusCode::UNAUTHORIZED);

    // Network snapshot includes ingested probe node
    let net: ApiEnvelope<NetworkSnapshot> = client
        .get(format!("{base}/api/network"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        net.data
            .unwrap()
            .nodes
            .iter()
            .any(|n| n.id == "edge-vps-01")
    );

    // Probe logs with secret -> redacted in /api/logs
    let raw_secret = ["sk", "-", "probeleaksecret12345678"].concat();
    let log_batch = ProbeLogBatch {
        node_id: "edge-vps-01".to_string(),
        sent_at: Utc::now(),
        records: vec![ProbeLogRecord {
            ts: Utc::now(),
            service: "sing-box".to_string(),
            severity: Severity::Warn,
            message: format!("relay warning token={raw_secret}"),
        }],
    };
    let log_bytes = serde_json::to_vec(&log_batch).unwrap();
    let log_nonce = "nonce-logs-1";
    let log_sig = sign_probe_payload(hmac_secret.as_bytes(), ts, log_nonce, &log_bytes).unwrap();
    let log_resp = client
        .post(format!("{base}/api/probe/logs"))
        .header("X-Cardo-Node", "edge-vps-01")
        .header("X-Cardo-Timestamp", ts.to_string())
        .header("X-Cardo-Nonce", log_nonce)
        .header("X-Cardo-Signature", log_sig)
        .header("Content-Type", "application/json")
        .body(log_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(log_resp.status(), StatusCode::OK);

    let logs: ApiEnvelope<LogsResponse> = client
        .get(format!(
            "{base}/api/logs?node_id=edge-vps-01&only_errors=true&kind=&limit=50"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entries = logs.data.unwrap().entries;
    assert_eq!(entries.len(), 1);
    assert!(!entries[0].message.contains(&raw_secret));

    // 5. Yang Proxy: 401 with WWW-Authenticate without token
    let unauth_mcp = client
        .post(format!("{base}/mcp/nmem/ro"))
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_mcp.status(), StatusCode::UNAUTHORIZED);
    assert!(unauth_mcp.headers().contains_key(header::WWW_AUTHENTICATE));

    // 6. Yang Proxy JSON: strips x-nmem-space-protocol, injects profile header, filters tools/list, preserves Mcp-Session-Id
    let ok_mcp = client
        .post(format!("{base}/mcp/nmem/ro"))
        .bearer_auth(&test_token)
        .header("x-nmem-space-protocol", "exact-v1")
        .header("mcp-session-id", "client-sess-1")
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_mcp.status(), StatusCode::OK);
    assert_eq!(ok_mcp.headers()["mcp-session-id"], "sess-json-99");
    let mcp_body: serde_json::Value = ok_mcp.json().await.unwrap();
    let tools = mcp_body["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], "memory_search");

    {
        let seen = upstream_st.seen_headers.lock().unwrap();
        let last = seen.last().unwrap();
        assert!(!last.contains_key("x-nmem-space-protocol"));
        assert!(!last.contains_key("authorization"));
        assert_eq!(
            last.get("x-nowledge-tool-schema-profile")
                .map(String::as_str),
            Some("google_genai")
        );
        assert_eq!(
            last.get("mcp-session-id").map(String::as_str),
            Some("client-sess-1")
        );
    }

    // 7. Yang Proxy policy_blocked on denied tool
    let blocked = client
        .post(format!("{base}/mcp/nmem/ro"))
        .bearer_auth(&test_token)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "memory_delete", "arguments": {} }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    let blocked_json: serde_json::Value = blocked.json().await.unwrap();
    assert_eq!(blocked_json["error"]["data"]["err_class"], "policy_blocked");

    // 7b. Logical Model Northbound routes (`/v1/models`, `/v1/chat/completions` Allow + Deny)
    let models_resp: serde_json::Value = client
        .get(format!("{base}/v1/models"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(models_resp["data"][0]["id"], "cardo/fast-lite");

    let denied_effort = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "cardo/fast-lite",
            "reasoning_effort": "high",
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_effort.status(), StatusCode::FORBIDDEN);

    let allowed_model = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "cardo/fast-lite",
            "reasoning_effort": "low",
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(allowed_model.status(), StatusCode::OK);
    let model_json: serde_json::Value = allowed_model.json().await.unwrap();
    assert_eq!(model_json["model"], "upstream-fast-v4");

    // 8. Yang Proxy SSE streaming: holds active_streams == 1 while stream open & rewrites SSE JSON-RPC frame
    let sse_resp = client
        .post(format!("{base}/mcp/nmem/ro"))
        .bearer_auth(&test_token)
        .header(header::ACCEPT, "text/event-stream")
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert_eq!(sse_resp.headers()["mcp-session-id"], "sess-sse-42");

    upstream_st.sse_started.notified().await;
    assert_eq!(
        state.active_stream_count(),
        1,
        "active_streams must be 1 while SSE stream is open"
    );
    upstream_st.sse_release.notify_one();

    let sse_text = sse_resp.text().await.unwrap();
    assert!(sse_text.contains("memory_search"));
    assert!(!sse_text.contains("memory_delete"));

    // Give background task a moment to drop ActiveStreamGuard
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        state.active_stream_count(),
        0,
        "active_streams must return to 0 after SSE closes"
    );

    // 9. Live ArcSwap hot-reload via /api/control/plan -> /api/control/apply + rollback + self-check auto-rollback
    let mut cfg_v2 = cfg.clone();
    cfg_v2.ai_pipe.mcp_profiles.push(McpProfileConfig {
        id: "hot-profile".to_string(),
        path: "/mcp/hot/v2".to_string(),
        upstream_id: "mock-mcp".to_string(),
        auth_scheme: AuthSchemeRequirement::StaticBearer,
        read_only: true,
        allow_tools: vec!["memory_search".to_string()],
        deny_tools: Vec::new(),
        write_tool_prefixes: Vec::new(),
        strip_headers: vec!["x-nmem-space-protocol".to_string()],
        inject_headers: BTreeMap::new(),
        max_response_bytes: Some(262_144),
        rate_limit_rpm: None,
        resource_name: None,
        scopes: Vec::new(),
    });
    let yaml_v2 = cfg_v2.to_yaml_string().unwrap();

    // Before reload: /mcp/hot/v2 -> 404
    let before = client
        .post(format!("{base}/mcp/hot/v2"))
        .bearer_auth(&test_token)
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(before.status(), StatusCode::NOT_FOUND);

    // Plan -> Apply
    let plan_resp: ApiEnvelope<PlanReceipt> = client
        .post(format!("{base}/api/control/plan"))
        .json(&serde_json::json!({ "yaml": yaml_v2 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(plan_resp.ok);
    let plan_id = plan_resp.data.unwrap().plan_id;

    let apply_resp: ApiEnvelope<ApplyReceipt> = client
        .post(format!("{base}/api/control/apply"))
        .json(&serde_json::json!({ "plan_id": plan_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(apply_resp.ok);

    // Immediately after ArcSwap reload: /mcp/hot/v2 -> 200 OK!
    let after = client
        .post(format!("{base}/mcp/hot/v2"))
        .bearer_auth(&test_token)
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 6, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), StatusCode::OK);

    // Self-check failure via Control MCP `/cardo/mcp` must automatically roll back and keep v2 intact!
    fail_health.store(true, Ordering::Release);
    let bad_ctrl = client
        .post(format!("{base}/cardo/mcp"))
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "cardo_mutate_test",
                "arguments": { "yaml": cfg.to_yaml_string().unwrap() }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ctrl.status(), StatusCode::OK);
    let bad_ctrl_json: serde_json::Value = bad_ctrl.json().await.unwrap();
    assert_eq!(bad_ctrl_json["error"]["data"]["rolled_back_on_error"], true);
    fail_health.store(false, Ordering::Release);

    // v2 route MUST still be active after failed self-check auto-rollback!
    let still_v2 = client
        .post(format!("{base}/mcp/hot/v2"))
        .bearer_auth(&test_token)
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 8, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(still_v2.status(), StatusCode::OK);

    // Explicit rollback restores original v1 config (/mcp/hot/v2 returns 404 again)
    let rb: ApiEnvelope<RollbackReceipt> = client
        .post(format!("{base}/api/control/rollback"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(rb.ok);

    let after_rb = client
        .post(format!("{base}/mcp/hot/v2"))
        .bearer_auth(&test_token)
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(after_rb.status(), StatusCode::NOT_FOUND);

    let _ = shutdown_tx.send(());
}

#[test]
fn bounded_pulse_channel_increments_dropped_events_without_blocking() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = tmp.path().join("data");
    cfg.server.pulse_channel_capacity = 2;

    // Deliberately keep `_rx` unpolled so bounded channel fills immediately.
    let (state, _rx) = KernelState::initialize(cfg, None).unwrap();
    for i in 0..10 {
        state.emit_pulse(StreamEvent {
            ts: Utc::now(),
            req_id: format!("req-{i}"),
            source: "ai_pipe".to_string(),
            endpoint_id: None,
            kind: StreamKind::GatewayPulse,
            severity: Severity::Ok,
            status: Some(200),
            err_class: ErrorClass::None,
            ttft_ms: Some(1),
            total_ms: Some(2),
            bytes: Some(10),
            redacted_summary: "test pulse".to_string(),
        });
    }
    assert_eq!(state.dropped_event_count(), 8);
}

#[test]
fn pack_release_and_module_manifest_verify_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let old_bin = tmp.path().join("cardo-old");
    let new_bin = tmp.path().join("cardo-new");
    let out_dir = tmp.path().join("release-out");
    std::fs::write(&old_bin, b"CARDO-BIN-V1-PAYLOAD-0000000000000000").unwrap();
    std::fs::write(&new_bin, b"CARDO-BIN-V2-PAYLOAD-1111111111111111-EXTENDED").unwrap();

    let packed = pack_signed_release(&PackReleaseParams {
        component: "cardo".to_string(),
        platform: "linux-x86_64".to_string(),
        version: "0.2.0".to_string(),
        from_version: Some("0.1.0".to_string()),
        old_bin: Some(old_bin),
        new_bin,
        out_dir: out_dir.clone(),
        signing_key_file: None,
    })
    .unwrap();

    assert_eq!(packed.manifest.version, "0.2.0");
    assert_eq!(packed.manifest.artifacts.len(), 1);
    assert_eq!(packed.manifest.deltas.len(), 1);
    assert!(out_dir.join("release-manifest.json").exists());
    assert!(out_dir.join("SHA256SUMS").exists());
    assert!(out_dir.join("cardo-linux-x86_64.delta").exists());

    // Signed module manifest verification (valid passes, tampered fails)
    let (sk, pk_hex) = generate_ed25519_keypair();
    let artifact_path = tmp.path().join("mod.wasm");
    std::fs::write(&artifact_path, b"module-bytes-v1").unwrap();
    let mut manifest = ModuleManifest {
        id: "example.custom.portal".to_string(),
        version: "1.0.0".to_string(),
        slot: SlotKind::Portal,
        sha256: sha256_hex(b"module-bytes-v1"),
        ed25519_sig: String::new(),
        capabilities: vec![Capability::ReadConfig],
        description: "Test signed module".to_string(),
        builtin: false,
    };
    manifest.ed25519_sig = sign_manifest_hex(&sk, &manifest);

    let manifest_path = tmp.path().join("manifest.json");
    std::fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let verified =
        verify_module_manifest_file(&manifest_path, &pk_hex, Some(&artifact_path)).unwrap();
    assert_eq!(verified.id, "example.custom.portal");

    // Tamper 1 byte in artifact -> fails SHA-256 check
    std::fs::write(&artifact_path, b"module-bytes-v2").unwrap();
    assert!(verify_module_manifest_file(&manifest_path, &pk_hex, Some(&artifact_path)).is_err());

    // Legitimately signed manifest requesting unauthorized slot capability MUST be rejected
    let mut escalated = manifest.clone();
    escalated.capabilities.push(Capability::ApplyConfig);
    escalated.ed25519_sig = sign_manifest_hex(&sk, &escalated);
    let escalated_path = tmp.path().join("escalated.json");
    std::fs::write(
        &escalated_path,
        serde_json::to_vec_pretty(&escalated).unwrap(),
    )
    .unwrap();
    let esc_err = verify_module_manifest_file(&escalated_path, &pk_hex, None).unwrap_err();
    assert!(
        esc_err.to_string().contains("least-privilege"),
        "expected least-privilege rejection, got: {esc_err}"
    );
}

#[tokio::test]
async fn cardo_cli_validate_pack_release_and_snapshot_once_work() {
    let bin = env!("CARGO_BIN_EXE_cardo");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let example_yaml = manifest_dir.join("../../cardo.example.yaml");
    let example_str = example_yaml.display().to_string();

    // 1. `cardo validate --config cardo.example.yaml --json` -> exit 0
    let val_ok = run_cmd_with_allowlist(
        bin,
        &["validate", "--config", &example_str, "--json"],
        None,
        10,
        &[bin],
    )
    .await
    .unwrap();
    assert_eq!(val_ok.status_code, 0, "stderr: {}", val_ok.stderr);
    let val_json: serde_json::Value = serde_json::from_str(&val_ok.stdout).unwrap();
    assert_eq!(val_json["valid"], true);

    // 2. `cardo validate` rejects wildcard 0.0.0.0 bind_host
    let tmp = tempfile::tempdir().unwrap();
    let bad_cfg = tmp.path().join("bad.yaml");
    std::fs::write(&bad_cfg, "version: 1\nserver:\n  bind_host: \"0.0.0.0\"\n").unwrap();
    let bad_str = bad_cfg.display().to_string();
    let val_bad =
        run_cmd_with_allowlist(bin, &["validate", "--config", &bad_str], None, 10, &[bin])
            .await
            .unwrap();
    assert_ne!(val_bad.status_code, 0);

    // 3. `cardo --config <tmp> --snapshot-once` -> exit 0 with JSON hub & 8 modules
    let mut snap_cfg = CardoConfig::default();
    snap_cfg.server.data_dir = tmp.path().join("snap-data");
    let snap_cfg_path = tmp.path().join("snap.yaml");
    write_file_0600(
        &snap_cfg_path,
        snap_cfg.to_yaml_string().unwrap().as_bytes(),
    )
    .unwrap();
    let snap_str = snap_cfg_path.display().to_string();
    let snap_out = run_cmd_with_allowlist(
        bin,
        &["--config", &snap_str, "--snapshot-once"],
        None,
        10,
        &[bin],
    )
    .await
    .unwrap();
    assert_eq!(snap_out.status_code, 0, "stderr: {}", snap_out.stderr);
    let snap_json: serde_json::Value = serde_json::from_str(&snap_out.stdout).unwrap();
    assert_eq!(snap_json["modules"].as_array().unwrap().len(), 8);

    // 4. `cardo pack-release` CLI command generates signed manifest & bsdiff40 delta
    let old_f = tmp.path().join("old.bin");
    let new_f = tmp.path().join("new.bin");
    let out_d = tmp.path().join("cli-dist");
    std::fs::write(&old_f, b"CLI-OLD-BINARY-DATA-0001").unwrap();
    std::fs::write(&new_f, b"CLI-NEW-BINARY-DATA-0002-UPDATED").unwrap();
    let old_s = old_f.display().to_string();
    let new_s = new_f.display().to_string();
    let out_s = out_d.display().to_string();
    let pack_out = run_cmd_with_allowlist(
        bin,
        &[
            "pack-release",
            "--old",
            &old_s,
            "--new",
            &new_s,
            "--out",
            &out_s,
            "--version",
            "0.2.0",
        ],
        None,
        15,
        &[bin],
    )
    .await
    .unwrap();
    assert_eq!(pack_out.status_code, 0, "stderr: {}", pack_out.stderr);
    assert!(out_d.join("release-manifest.json").exists());
    assert!(out_d.join("SHA256SUMS").exists());
}

#[tokio::test]
async fn self_update_applies_signed_delta_respects_idle_gate_and_rolls_back() {
    let tmp = tempfile::tempdir().unwrap();
    let platform = current_platform().unwrap().to_string();

    let installed = tmp.path().join("cardo");
    let v1_bytes = b"#!/usr/bin/env sh\necho \"cardo 0.1.0\"\n# payload-v1-00000000000000000000\n";
    let v2_bytes =
        b"#!/usr/bin/env sh\necho \"cardo 0.2.0\"\n# payload-v2-11111111111111111111-EXTENDED\n";
    std::fs::write(&installed, v1_bytes).unwrap();

    let new_src = tmp.path().join("cardo-v2");
    std::fs::write(&new_src, v2_bytes).unwrap();
    let dist_dir = tmp.path().join("dist");

    let packed = pack_signed_release(&PackReleaseParams {
        component: "cardo".to_string(),
        platform: platform.clone(),
        version: "0.2.0".to_string(),
        from_version: Some("0.1.0".to_string()),
        old_bin: Some(installed.clone()),
        new_bin: new_src,
        out_dir: dist_dir.clone(),
        signing_key_file: None,
    })
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");

    let manifest_bytes = std::fs::read(dist_dir.join("release-manifest.json")).unwrap();
    let delta_name = format!("cardo-{platform}.delta");
    let full_name = format!("cardo-{platform}");
    let delta_bytes = std::fs::read(dist_dir.join(&delta_name)).unwrap();
    let full_bytes = std::fs::read(dist_dir.join(&full_name)).unwrap();

    let releases_json = serde_json::json!([
        {
            "tag_name": "v0.3.0-rc.1",
            "draft": false,
            "prerelease": true,
            "assets": []
        },
        {
            "tag_name": "v0.2.0",
            "draft": false,
            "prerelease": false,
            "assets": [
                { "name": "release-manifest.json", "browser_download_url": format!("{base}/assets/release-manifest.json") },
                { "name": delta_name, "browser_download_url": format!("{base}/assets/delta") },
                { "name": full_name, "browser_download_url": format!("{base}/assets/full") }
            ]
        }
    ]);

    let app = Router::new()
        .route(
            "/repos/example-org/cardo/releases",
            axum::routing::get({
                let r = releases_json.clone();
                move || {
                    let r = r.clone();
                    async move { Json(r) }
                }
            }),
        )
        .route(
            "/assets/release-manifest.json",
            axum::routing::get(move || {
                let m = manifest_bytes.clone();
                async move { m }
            }),
        )
        .route(
            "/assets/delta",
            axum::routing::get(move || {
                let d = delta_bytes.clone();
                async move { d }
            }),
        )
        .route(
            "/assets/full",
            axum::routing::get(move || {
                let f = full_bytes.clone();
                async move { f }
            }),
        );

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let upd_cfg = UpdateConfig {
        enabled: true,
        repo: "example-org/cardo".to_string(),
        api_base: base,
        publisher_pubkey_hex: Some(packed.pubkey_hex.clone()),
        proxy_url: None,
        idle_window_start: "00:00".to_string(),
        idle_window_end: "00:00".to_string(), // 24h window for deterministic test
        min_idle_secs: 60,
        github_token_ref: None,
    };

    // 1. Active stream > 0 -> IdleGate DEFERS update!
    let deferred = run_self_update(&SelfUpdateOptions {
        component: "cardo".to_string(),
        current_version: "0.1.0".to_string(),
        config: upd_cfg.clone(),
        target_version: None,
        check_only: false,
        rollback: false,
        bin_path: Some(installed.clone()),
        force_idle: false,
        active_streams: 2,
        idle_for_secs: 300,
        config_tx_active: false,
        github_token: None,
        verify_staged_binary: true,
    })
    .await
    .unwrap();
    assert!(matches!(deferred, SelfUpdateOutcome::Deferred { .. }));
    assert_eq!(std::fs::read(&installed).unwrap(), v1_bytes);

    // 2. active_streams == 0 & quiet -> applies signed bsdiff40 delta and verifies `--version`!
    let applied = run_self_update(&SelfUpdateOptions {
        component: "cardo".to_string(),
        current_version: "0.1.0".to_string(),
        config: upd_cfg.clone(),
        target_version: None,
        check_only: false,
        rollback: false,
        bin_path: Some(installed.clone()),
        force_idle: false,
        active_streams: 0,
        idle_for_secs: 300,
        config_tx_active: false,
        github_token: None,
        verify_staged_binary: true,
    })
    .await
    .unwrap();
    match applied {
        SelfUpdateOutcome::Updated {
            transfer_mode,
            to_version,
            ..
        } => {
            assert_eq!(transfer_mode, "delta");
            assert_eq!(to_version, "0.2.0");
        }
        other => panic!("expected Updated via delta, got {other:?}"),
    }
    assert_eq!(std::fs::read(&installed).unwrap(), v2_bytes);

    // 3. Rollback restores original v1 binary from `.bak`!
    let rb = run_self_update(&SelfUpdateOptions {
        component: "cardo".to_string(),
        current_version: "0.2.0".to_string(),
        config: upd_cfg,
        target_version: None,
        check_only: false,
        rollback: true,
        bin_path: Some(installed.clone()),
        force_idle: false,
        active_streams: 0,
        idle_for_secs: 300,
        config_tx_active: false,
        github_token: None,
        verify_staged_binary: true,
    })
    .await
    .unwrap();
    assert!(matches!(rb, SelfUpdateOutcome::RolledBack { .. }));
    assert_eq!(std::fs::read(&installed).unwrap(), v1_bytes);

    // 4. Signed corrupt non-executable binary MUST fail ENOEXEC self-check and NOT replace installed!
    let corrupt_src = tmp.path().join("cardo-corrupt");
    std::fs::write(&corrupt_src, b"\x7fBAD-NOT-AN-EXECUTABLE-BINARY").unwrap();
    let corrupt_dist = tmp.path().join("dist-corrupt");
    let corrupt_packed = pack_signed_release(&PackReleaseParams {
        component: "cardo".to_string(),
        platform: platform.clone(),
        version: "0.3.0".to_string(),
        from_version: None,
        old_bin: None,
        new_bin: corrupt_src,
        out_dir: corrupt_dist.clone(),
        signing_key_file: None,
    })
    .unwrap();

    let corrupt_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let corrupt_addr = corrupt_listener.local_addr().unwrap();
    let corrupt_base = format!("http://{corrupt_addr}");
    let corrupt_manifest = std::fs::read(corrupt_dist.join("release-manifest.json")).unwrap();
    let corrupt_full = std::fs::read(corrupt_dist.join(&full_name)).unwrap();
    let corrupt_releases = serde_json::json!([{
        "tag_name": "v0.3.0",
        "draft": false,
        "prerelease": false,
        "assets": [
            { "name": "release-manifest.json", "browser_download_url": format!("{corrupt_base}/assets/release-manifest.json") },
            { "name": full_name, "browser_download_url": format!("{corrupt_base}/assets/full") }
        ]
    }]);
    let corrupt_app = Router::new()
        .route(
            "/repos/example-org/cardo/releases",
            axum::routing::get(move || {
                let r = corrupt_releases.clone();
                async move { Json(r) }
            }),
        )
        .route(
            "/assets/release-manifest.json",
            axum::routing::get(move || {
                let m = corrupt_manifest.clone();
                async move { m }
            }),
        )
        .route(
            "/assets/full",
            axum::routing::get(move || {
                let f = corrupt_full.clone();
                async move { f }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(corrupt_listener, corrupt_app).await;
    });

    let corrupt_err = run_self_update(&SelfUpdateOptions {
        component: "cardo".to_string(),
        current_version: "0.1.0".to_string(),
        config: UpdateConfig {
            enabled: true,
            repo: "example-org/cardo".to_string(),
            api_base: corrupt_base,
            publisher_pubkey_hex: Some(corrupt_packed.pubkey_hex),
            proxy_url: None,
            idle_window_start: "00:00".to_string(),
            idle_window_end: "00:00".to_string(),
            min_idle_secs: 60,
            github_token_ref: None,
        },
        target_version: None,
        check_only: false,
        rollback: false,
        bin_path: Some(installed.clone()),
        force_idle: true,
        active_streams: 0,
        idle_for_secs: 300,
        config_tx_active: false,
        github_token: None,
        verify_staged_binary: true,
    })
    .await
    .unwrap_err();
    assert!(
        corrupt_err.to_string().contains("--version"),
        "expected staged --version execution error, got: {corrupt_err}"
    );
    assert_eq!(std::fs::read(&installed).unwrap(), v1_bytes);
}
