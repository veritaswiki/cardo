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
    OAuth21Config, SecretRef, StaticBearerClient, UpdateConfig, UpstreamAuthMode,
    list_config_backups,
};
use cardo_core::crypto::{
    generate_ed25519_keypair, sha256_hex, sign_probe_payload, verify_mode_0600, write_file_0600,
};
use cardo_core::exec::run_cmd_with_allowlist;
use cardo_core::model::{
    AiConnectSnapshot, AlertBannerItem, ApiEnvelope, DiagnosticBundle, EndpointKind, ErrorClass,
    HealthzResponse, HubSnapshot, LogsResponse, ModuleStatusView, NetworkSnapshot, PortalGroupView,
    ProbeHeartbeat, ProbeLogBatch, ProbeLogRecord, Severity, StreamEvent, StreamKind,
    UpdateStatusView,
};
use cardo_core::module::{
    ApplyReceipt, Capability, ModuleManifest, PlanReceipt, PortalSlot, RollbackReceipt, SlotHealth,
    SlotKind, sign_manifest_hex,
};
use cardo_kernel::state::ModuleBuilder;
use cardo_kernel::updater::{
    PackReleaseParams, SelfUpdateOptions, SelfUpdateOutcome, current_platform, pack_signed_release,
    probe_local_daemon_health, run_self_update, verify_module_manifest_file,
};
use cardo_kernel::{KernelState, spawn_test_server};
use cardo_modules::{DefaultPortal, build_default_modules};
use chrono::{Duration as ChronoDuration, Utc};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

/// Minimal wrapper around the real `DefaultPortal` used solely to simulate a slot
/// self-check failure during hot-reload auto-rollback tests (all 8 production Bagua
/// slots from `build_default_modules` run for real).
struct ToggleHealthPortal {
    inner: Arc<dyn PortalSlot>,
    unhealthy: bool,
}

#[async_trait]
impl PortalSlot for ToggleHealthPortal {
    fn manifest(&self) -> &ModuleManifest {
        self.inner.manifest()
    }

    fn health(&self) -> SlotHealth {
        if self.unhealthy {
            SlotHealth::Unhealthy {
                reason: "simulated unhealthy portal slot".to_string(),
            }
        } else {
            self.inner.health()
        }
    }

    fn resolve_groups(&self, tailnet_available: bool) -> Vec<PortalGroupView> {
        self.inner.resolve_groups(tailnet_available)
    }

    async fn build_hub_snapshot(
        &self,
        active_streams: usize,
        dropped_events: u64,
        alerts: Vec<AlertBannerItem>,
        modules: Vec<ModuleStatusView>,
        update: UpdateStatusView,
        tailnet_available: bool,
    ) -> Result<HubSnapshot> {
        self.inner
            .build_hub_snapshot(
                active_streams,
                dropped_events,
                alerts,
                modules,
                update,
                tailnet_available,
            )
            .await
    }
}

fn make_real_builder_with_health_toggle(fail_next_portal_health: Arc<AtomicBool>) -> ModuleBuilder {
    Arc::new(move |cfg: &CardoConfig, dir: PathBuf| {
        let mods = build_default_modules(cfg, dir)?;
        if fail_next_portal_health.load(Ordering::Acquire) {
            let portal_manifest = mods.registry().portal.active_manifest();
            let real_portal: Arc<dyn PortalSlot> = Arc::new(DefaultPortal::new(
                portal_manifest.clone(),
                cfg.portal.clone(),
            ));
            mods.registry().portal.stage(
                Arc::new(ToggleHealthPortal {
                    inner: real_portal,
                    unhealthy: true,
                }),
                portal_manifest,
            )?;
            let _ = mods.registry().portal.commit_staged()?;
        }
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

    let test_token = "tok-integration-123456".to_string();
    let bearer_file = tmp.path().join("static-bearer.key");
    write_file_0600(&bearer_file, test_token.as_bytes()).unwrap();
    let oauth_pass = tmp.path().join("oauth-pass.key");
    let oauth_jwt = tmp.path().join("oauth-jwt.key");
    let oauth_csrf = tmp.path().join("oauth-csrf.key");
    write_file_0600(&oauth_pass, b"test-oauth-passphrase-12345").unwrap();
    write_file_0600(&oauth_jwt, b"test-oauth-jwt-secret-0123456789abcdef").unwrap();
    write_file_0600(&oauth_csrf, b"test-oauth-csrf-secret-0123456789abcdef").unwrap();

    let (upstream_addr, upstream_st) = spawn_mock_upstream().await;

    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = data_dir.clone();
    cfg.mesh.tailscale_enabled = false;
    cfg.identity.probe_hmac_secret =
        Some(SecretRef::new(format!("file:{}", secret_file.display())));
    cfg.identity.static_bearers.push(StaticBearerClient {
        id: "test-agent".to_string(),
        token_ref: SecretRef::new(format!("file:{}", bearer_file.display())),
        scopes: vec!["mcp:tools".to_string(), "models:invoke".to_string()],
        allowed_routes: Vec::new(),
    });
    cfg.identity.oauth21 = Some(OAuth21Config {
        enabled: true,
        public_base_url: "https://mem.cardo.example".to_string(),
        passphrase_ref: SecretRef::new(format!("file:{}", oauth_pass.display())),
        jwt_secret_ref: SecretRef::new(format!("file:{}", oauth_jwt.display())),
        csrf_secret_ref: SecretRef::new(format!("file:{}", oauth_csrf.display())),
        static_client_id: None,
        static_client_secret_ref: None,
        allowed_scopes: vec!["mcp:tools".to_string()],
        access_token_ttl_secs: 3600,
        refresh_token_ttl_days: 30,
        state_file: PathBuf::from("oauth-state.json"),
    });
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
    let builder = make_real_builder_with_health_toggle(Arc::clone(&fail_health));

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
        workspace_id: None,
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
        .bearer_auth(&test_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(models_resp["data"][0]["id"], "cardo/fast-lite");

    let denied_effort = client
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(&test_token)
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
        .bearer_auth(&test_token)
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
    let apply_data = apply_resp.data.unwrap();
    let backup_path = PathBuf::from(apply_data.backup_path.unwrap());
    assert!(backup_path.exists());
    verify_mode_0600(&backup_path).unwrap();
    // Single-owner backup: ONLY one `snapshot-*.yaml` file created (zero `cardo-config-*.yaml`).
    let all_backup_entries: Vec<String> = std::fs::read_dir(data_dir.join("backups"))
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    assert_eq!(all_backup_entries.len(), 1);
    assert!(all_backup_entries[0].starts_with("snapshot-"));

    // (c) `recent_plans` MUST survive hot-reload!
    let ai_after_apply: ApiEnvelope<AiConnectSnapshot> = client
        .get(format!("{base}/api/ai-connect"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ai_snap = ai_after_apply.data.unwrap();
    assert!(ai_snap.can_rollback);
    assert!(
        ai_snap
            .recent_plans
            .iter()
            .any(|p| p.plan_id == plan_id && p.status == "applied"),
        "recent_plans must survive ArcSwap hot-reload and preserve applied plan"
    );

    // Immediately after ArcSwap reload: /mcp/hot/v2 -> 200 OK!
    let after = client
        .post(format!("{base}/mcp/hot/v2"))
        .bearer_auth(&test_token)
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 6, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), StatusCode::OK);

    // (b) Self-check failure via REAL Control MCP `cardo_plan_config` + `cardo_apply_plan`
    // MUST auto-rollback, create ZERO new backups, and NEVER mark the plan `applied`!
    let mcp_plan_resp: serde_json::Value = client
        .post(format!("{base}/cardo/mcp"))
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 70,
            "method": "tools/call",
            "params": {
                "name": "cardo_plan_config",
                "arguments": { "proposed_yaml": cfg.to_yaml_string().unwrap() }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bad_plan_id = mcp_plan_resp["result"]["structuredContent"]["plan_id"]
        .as_str()
        .unwrap()
        .to_string();

    let backups_before_failed_apply = list_config_backups(&data_dir).len();
    fail_health.store(true, Ordering::Release);
    let bad_ctrl = client
        .post(format!("{base}/cardo/mcp"))
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "cardo_apply_plan",
                "arguments": { "plan_id": bad_plan_id }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ctrl.status(), StatusCode::OK);
    let bad_ctrl_json: serde_json::Value = bad_ctrl.json().await.unwrap();
    assert_eq!(bad_ctrl_json["error"]["data"]["rolled_back_on_error"], true);
    fail_health.store(false, Ordering::Release);

    // Zero phantom backups created on failed self-check, and plan is NOT marked `applied`!
    assert_eq!(
        list_config_backups(&data_dir).len(),
        backups_before_failed_apply
    );
    let plans_after_fail = state.runtime.load().modules.control_mcp().recent_plans();
    let failed_plan = plans_after_fail
        .iter()
        .find(|p| p.plan_id == bad_plan_id)
        .expect("failed plan present in history");
    assert_ne!(failed_plan.status, "applied");
    assert_eq!(failed_plan.status, "failed");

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
    // and consumes the backup so a second rollback returns 409 (zero A <-> B ping-pong!).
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
    assert!(!state.can_rollback());

    let second_rb = client
        .post(format!("{base}/api/control/rollback"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(second_rb.status(), StatusCode::CONFLICT);

    let after_rb = client
        .post(format!("{base}/mcp/hot/v2"))
        .bearer_auth(&test_token)
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(after_rb.status(), StatusCode::NOT_FOUND);

    // Verify /cardo/mcp apply records `plan_id` in SQLite config_snapshots and rolls back via cardo_rollback.
    let mcp_plan_v2: serde_json::Value = client
        .post(format!("{base}/cardo/mcp"))
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 71,
            "method": "tools/call",
            "params": {
                "name": "cardo_plan_config",
                "arguments": { "proposed_yaml": yaml_v2 }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mcp_plan_id = mcp_plan_v2["result"]["structuredContent"]["plan_id"]
        .as_str()
        .unwrap()
        .to_string();
    let mcp_apply: serde_json::Value = client
        .post(format!("{base}/cardo/mcp"))
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 72,
            "method": "tools/call",
            "params": {
                "name": "cardo_apply_plan",
                "arguments": { "plan_id": mcp_plan_id }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        mcp_apply["result"]["structuredContent"]["backup_path"]
            .as_str()
            .is_some()
    );
    let audit_rows = state.store.recent_config_snapshots(10).unwrap();
    assert!(
        audit_rows
            .iter()
            .any(|r| r.plan_id.as_deref() == Some(mcp_plan_id.as_str())),
        "Control MCP apply must record plan_id in SQLite config_snapshots"
    );
    let mcp_rb: serde_json::Value = client
        .post(format!("{base}/cardo/mcp"))
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 73,
            "method": "tools/call",
            "params": { "name": "cardo_rollback", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        mcp_rb["result"]["structuredContent"]["restored_sha256"]
            .as_str()
            .is_some()
    );
    assert!(!state.can_rollback());

    let _ = shutdown_tx.send(());
}

#[tokio::test]
async fn batch_b2_regressions_guardrails_persistence_diagnostics_proxy_and_live_idlegate() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let hmac_file = tmp.path().join("probe.key");
    let hmac_secret = "b2-probe-secret-0123456789abcdef";
    write_file_0600(&hmac_file, hmac_secret.as_bytes()).unwrap();

    // --- Regression (a): `allow_apply=false` blocks BOTH `/cardo/mcp` and `/api/control/rollback` ---
    let mut ro_cfg = CardoConfig::default();
    ro_cfg.server.data_dir = data_dir.clone();
    ro_cfg.mesh.tailscale_enabled = false;
    ro_cfg.control_mcp.allow_apply = false;
    ro_cfg.identity.probe_hmac_secret =
        Some(SecretRef::new(format!("file:{}", hmac_file.display())));

    // Plant an active backup snapshot on disk to prove rollback is still strictly blocked when allow_apply=false!
    let sha = ro_cfg.canonical_sha256().unwrap();
    cardo_core::config::write_config_backup(&data_dir, &ro_cfg, &sha, 5).unwrap();

    let (ro_addr, ro_state, ro_shutdown) =
        spawn_test_server(ro_cfg.clone(), None, None).await.unwrap();
    let ro_base = format!("http://{ro_addr}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    assert!(!ro_state.can_rollback());

    let http_rb = client
        .post(format!("{ro_base}/api/control/rollback"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(http_rb.status(), StatusCode::FORBIDDEN);
    let http_rb_json: serde_json::Value = http_rb.json().await.unwrap();
    assert_eq!(http_rb_json["error"]["err_class"], "policy_blocked");

    let mcp_rb: serde_json::Value = client
        .post(format!("{ro_base}/cardo/mcp"))
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "cardo_rollback", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mcp_rb["error"]["code"], -32003);
    assert_eq!(mcp_rb["error"]["data"]["err_class"], "policy_blocked");
    // Backup must remain untouched on disk!
    assert_eq!(list_config_backups(&data_dir).len(), 1);

    // Seed a stale heartbeat (10 minutes old) & probe log + error pulse into SQLite, then shut down.
    let stale_ts = Utc::now() - ChronoDuration::seconds(600);
    ro_state
        .store
        .upsert_heartbeat_at(
            &ProbeHeartbeat {
                node_id: "dead-edge-01".to_string(),
                hostname: "dead-edge-01".to_string(),
                role: "relay".to_string(),
                tailscale_ip: Some("100.64.0.99".to_string()),
                cpu_cores: 2,
                cpu_user_pct: 5.0,
                cpu_system_pct: 1.0,
                cpu_steal_pct: 0.2,
                mem_used_mib: 128,
                mem_total_mib: 512,
                mem_avail_mib: 384,
                load_1m: 0.1,
                uptime_secs: 1000,
                rss_kib: Some(4096),
                disks: Vec::new(),
                services: Vec::new(),
                timestamp: stale_ts,
                workspace_id: None,
            },
            stale_ts,
        )
        .unwrap();
    ro_state
        .store
        .insert_probe_logs(&ProbeLogBatch {
            node_id: "dead-edge-01".to_string(),
            sent_at: Utc::now(),
            records: vec![ProbeLogRecord {
                ts: Utc::now(),
                service: "sing-box".to_string(),
                severity: Severity::Critical,
                message: "edge tunnel timeout".to_string(),
            }],
        })
        .unwrap();
    ro_state.emit_pulse(StreamEvent {
        ts: Utc::now(),
        req_id: "req-diag-unique-1".to_string(),
        source: "ai_pipe:test".to_string(),
        endpoint_id: Some("mock-up".to_string()),
        kind: StreamKind::GatewayPulse,
        severity: Severity::Critical,
        status: Some(502),
        err_class: ErrorClass::UpstreamError,
        ttft_ms: Some(12),
        total_ms: Some(25),
        bytes: Some(0),
        redacted_summary: "POST /v1/chat/completions upstream body read error".to_string(),
    });
    let _ = ro_shutdown.send(());
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // --- Regressions (d), (e), (f) after fresh restart reading the same `data_dir` ---
    // Spawn a broken raw TCP server that sends HTTP 200 with Content-Length: 500 then drops socket
    // after 5 bytes (for Regression (g): `/v1/*` returns 502 instead of silent 200 empty body!).
    let broken_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broken_addr = broken_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = broken_listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = [0u8; 2048];
                let _ = sock.read(&mut req_buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\nConnection: close\r\n\r\n{\"par",
                    )
                    .await;
                let _ = sock.shutdown().await;
            });
        }
    });

    // Spawn an infinite SSE upstream that stays open until dropped (for SSE client-drop test).
    let sse_started = Arc::new(tokio::sync::Notify::new());
    let sse_started_bg = Arc::clone(&sse_started);
    let sse_app = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let started = Arc::clone(&sse_started_bg);
            async move {
                let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(Bytes::from("data: {\"delta\":\"hi\"}\n\n")))
                        .await;
                    started.notify_one();
                    // Hold stream open until client disconnects and drops rx.
                    tx.closed().await;
                });
                let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
                *resp.status_mut() = StatusCode::OK;
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/event-stream"),
                );
                resp
            }
        }),
    );
    let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sse_addr = sse_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(sse_listener, sse_app).await;
    });

    let mut cfg2 = CardoConfig::default();
    cfg2.server.data_dir = data_dir.clone();
    cfg2.mesh.tailscale_enabled = false;
    cfg2.mesh.probe_stale_after_secs = 60;
    cfg2.ai_pipe.upstreams.push(AiUpstreamConfig {
        id: "broken-model".to_string(),
        kind: EndpointKind::ModelUpstream,
        url: format!("http://{broken_addr}/v1"),
        auth_mode: UpstreamAuthMode::None,
        auth_header: None,
        auth_secret_ref: None,
        disable_keepalive: true,
        timeout_secs: 5,
    });
    cfg2.ai_pipe.upstreams.push(AiUpstreamConfig {
        id: "sse-model".to_string(),
        kind: EndpointKind::ModelUpstream,
        url: format!("http://{sse_addr}/v1"),
        auth_mode: UpstreamAuthMode::None,
        auth_header: None,
        auth_secret_ref: None,
        disable_keepalive: true,
        timeout_secs: 5,
    });
    cfg2.ai_pipe.model_aliases.push(ModelAliasConfig {
        alias: "cardo/broken".to_string(),
        upstream_id: "broken-model".to_string(),
        upstream_model: "broken-v1".to_string(),
        context_window: 32_000,
        max_output_tokens: Some(4096),
        allowed_efforts: vec!["low".to_string()],
        denied_efforts: Vec::new(),
        rpm_limit: None,
        daily_budget_usd: None,
        enabled: true,
        phase_note: "broken upstream test".to_string(),
    });
    cfg2.ai_pipe.model_aliases.push(ModelAliasConfig {
        alias: "cardo/sse".to_string(),
        upstream_id: "sse-model".to_string(),
        upstream_model: "sse-v1".to_string(),
        context_window: 32_000,
        max_output_tokens: Some(4096),
        allowed_efforts: vec!["low".to_string()],
        denied_efforts: Vec::new(),
        rpm_limit: None,
        daily_budget_usd: None,
        enabled: true,
        phase_note: "sse upstream test".to_string(),
    });

    let (addr2, state2, shutdown2) = spawn_test_server(cfg2.clone(), None, None).await.unwrap();
    let base2 = format!("http://{addr2}");

    // (d) Stale SQLite heartbeat MUST remain `reachable: false` after restart AND hot-reload!
    let net_restart: ApiEnvelope<NetworkSnapshot> = client
        .get(format!("{base2}/api/network"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dead_node = net_restart
        .data
        .unwrap()
        .nodes
        .into_iter()
        .find(|n| n.id == "dead-edge-01")
        .expect("persisted stale node must appear");
    assert!(
        !dead_node.reachable,
        "stale SQLite heartbeat must NOT resurrect as reachable=true on restart"
    );

    // Hot-reload config and verify stale heartbeat STILL stays `reachable: false`!
    let mut cfg2_reloaded = cfg2.clone();
    cfg2_reloaded.server.max_request_body_bytes = 2048;
    state2
        .apply_new_config(cfg2_reloaded, "test_reload", None, None, "test reload")
        .await
        .unwrap();
    let _ = state2.collect_snapshots_once().await;
    let net_reloaded: ApiEnvelope<NetworkSnapshot> = client
        .get(format!("{base2}/api/network"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dead_node_after_reload = net_reloaded
        .data
        .unwrap()
        .nodes
        .into_iter()
        .find(|n| n.id == "dead-edge-01")
        .expect("persisted stale node must survive hot-reload");
    assert!(
        !dead_node_after_reload.reachable,
        "stale SQLite heartbeat must NOT resurrect as reachable=true after hot-reload"
    );

    // Verify dynamic `server.max_request_body_bytes` hot-reloaded to 2048 bytes rejects 4 KiB body!
    let big_payload = serde_json::json!({ "yaml": "a".repeat(4096) });
    let too_big = client
        .post(format!("{base2}/api/control/plan"))
        .json(&big_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // (f) `source=probe` MUST hit SQLite after restart (both `/api/logs` and `/cardo/mcp` `cardo_logs_query`)!
    let probe_logs: ApiEnvelope<LogsResponse> = client
        .get(format!("{base2}/api/logs?source=probe"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let probe_data = probe_logs.data.unwrap();
    assert_eq!(probe_data.total_matched, 1);
    assert_eq!(probe_data.entries[0].source, "probe:dead-edge-01");

    let mcp_logs: serde_json::Value = client
        .post(format!("{base2}/cardo/mcp"))
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "cardo_logs_query",
                "arguments": { "source": "probe", "only_errors": true }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        mcp_logs["result"]["structuredContent"]["matched"],
        serde_json::json!(1)
    );

    // (e) `/api/diagnostics` MUST have 0 duplicate errors and 0 duplicate pulses!
    let diag: ApiEnvelope<DiagnosticBundle> = client
        .get(format!("{base2}/api/diagnostics"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bundle = diag.data.unwrap();
    assert!(!bundle.recent_errors.is_empty());
    assert!(!bundle.recent_pulses.is_empty());
    let mut err_keys = HashSet::new();
    for e in &bundle.recent_errors {
        let k = (
            e.ts.timestamp_millis(),
            e.source.clone(),
            e.req_id.clone(),
            e.message.clone(),
        );
        assert!(
            err_keys.insert(k),
            "duplicate error in /api/diagnostics: {e:?}"
        );
    }
    let mut pulse_keys = HashSet::new();
    for p in &bundle.recent_pulses {
        let k = (
            p.ts.timestamp_millis(),
            p.req_id.clone(),
            p.source.clone(),
            p.redacted_summary.clone(),
        );
        assert!(
            pulse_keys.insert(k),
            "duplicate pulse in /api/diagnostics: {p:?}"
        );
    }

    // (g1) `/v1/*` MUST return 502 (`upstream_error`) on truncated/broken upstream body (never 200 empty)!
    let broken_resp = client
        .post(format!("{base2}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "cardo/broken",
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(broken_resp.status(), StatusCode::BAD_GATEWAY);
    let broken_json: serde_json::Value = broken_resp.json().await.unwrap();
    assert_eq!(broken_json["error"]["err_class"], "upstream_error");

    // (g2) SSE client drop MUST immediately decrement `active_streams` to 0 AND live daemon
    // `probe_local_daemon_health` reflects active_streams accurately!
    let live_idle = probe_local_daemon_health("127.0.0.1", addr2.port())
        .await
        .expect("live daemon healthz must respond");
    assert_eq!(live_idle.active_streams, 0);

    let sse_resp = client
        .post(format!("{base2}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "cardo/sse",
            "stream": true,
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    sse_started.notified().await;
    assert_eq!(state2.active_stream_count(), 1);

    let live_busy = probe_local_daemon_health("127.0.0.1", addr2.port())
        .await
        .expect("live daemon healthz must respond while SSE active");
    assert_eq!(live_busy.active_streams, 1);
    assert!(!live_busy.idle_gate_ready);

    // Drop client response mid-stream -> `tx.closed()` breaks SSE task & drops ActiveStreamGuard immediately!
    drop(sse_resp);
    let mut dropped_cleanly = false;
    for _ in 0..30 {
        if state2.active_stream_count() == 0 {
            dropped_cleanly = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        dropped_cleanly,
        "active_streams must return to 0 promptly after SSE client disconnects"
    );

    let _ = shutdown2.send(());

    // --- Concurrency / TOCTOU drift regression: competing plans & duplicate apply ---
    let tmp_race = tempfile::tempdir().unwrap();
    let mut race_cfg = CardoConfig::default();
    race_cfg.server.data_dir = tmp_race.path().join("data");
    race_cfg.mesh.tailscale_enabled = false;
    let (race_addr, _race_state, race_shutdown) = spawn_test_server(race_cfg.clone(), None, None)
        .await
        .unwrap();
    let race_base = format!("http://{race_addr}");

    let mut cfg_a = race_cfg.clone();
    cfg_a.server.port = 18111;
    let mut cfg_b = race_cfg.clone();
    cfg_b.server.port = 18112;

    let plan_a: ApiEnvelope<PlanReceipt> = client
        .post(format!("{race_base}/api/control/plan"))
        .json(&serde_json::json!({ "yaml": cfg_a.to_yaml_string().unwrap() }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let plan_b: ApiEnvelope<PlanReceipt> = client
        .post(format!("{race_base}/api/control/plan"))
        .json(&serde_json::json!({ "yaml": cfg_b.to_yaml_string().unwrap() }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pid_a = plan_a.data.unwrap().plan_id;
    let pid_b = plan_b.data.unwrap().plan_id;

    let (res_a, res_b) = tokio::join!(
        client
            .post(format!("{race_base}/api/control/apply"))
            .json(&serde_json::json!({ "plan_id": pid_a }))
            .send(),
        client
            .post(format!("{race_base}/api/control/apply"))
            .json(&serde_json::json!({ "plan_id": pid_b }))
            .send(),
    );
    let ok_a = res_a.unwrap().status().is_success();
    let ok_b = res_b.unwrap().status().is_success();
    assert_ne!(
        ok_a, ok_b,
        "exactly one of two competing concurrent plans against the same base_sha256 must succeed"
    );
    assert_eq!(
        list_config_backups(&race_cfg.server.data_dir).len(),
        1,
        "competing concurrent applies must write exactly ONE backup snapshot"
    );

    // Concurrent duplicate apply of the exact same plan_id (even for a no-op change)
    let cur_cfg = _race_state.runtime.load().config.clone();
    let plan_dup: ApiEnvelope<PlanReceipt> = client
        .post(format!("{race_base}/api/control/plan"))
        .json(&serde_json::json!({ "yaml": cur_cfg.to_yaml_string().unwrap() }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pid_dup = plan_dup.data.unwrap().plan_id;
    let (dup1, dup2) = tokio::join!(
        client
            .post(format!("{race_base}/api/control/apply"))
            .json(&serde_json::json!({ "plan_id": pid_dup }))
            .send(),
        client
            .post(format!("{race_base}/api/control/apply"))
            .json(&serde_json::json!({ "plan_id": pid_dup }))
            .send(),
    );
    assert_ne!(
        dup1.unwrap().status().is_success(),
        dup2.unwrap().status().is_success(),
        "concurrent duplicate apply of identical plan_id must succeed at most once"
    );

    let _ = race_shutdown.send(());

    // --- Batch B3 regression: `vault.extra_redact_patterns` applies on 100% of HTTP errors (api/ + proxy/) ---
    let tmp_redact = tempfile::tempdir().unwrap();
    let mut redact_cfg = CardoConfig::default();
    redact_cfg.server.data_dir = tmp_redact.path().join("data");
    redact_cfg.mesh.tailscale_enabled = false;
    redact_cfg.vault.extra_redact_patterns = vec!["CORP_ERR_MARKER_[0-9]{4}".to_string()];
    let (redact_addr, _redact_state, redact_shutdown) =
        spawn_test_server(redact_cfg, None, None).await.unwrap();
    let redact_base = format!("http://{redact_addr}");

    // 1. `api/control`: error message containing custom pattern (unknown plan_id) MUST be scrubbed!
    let api_err_resp = client
        .post(format!("{redact_base}/api/control/apply"))
        .json(&serde_json::json!({ "plan_id": "CORP_ERR_MARKER_7788" }))
        .send()
        .await
        .unwrap();
    assert_eq!(api_err_resp.status(), StatusCode::BAD_REQUEST);
    let api_err_body = api_err_resp.text().await.unwrap();
    assert!(
        !api_err_body.contains("CORP_ERR_MARKER_7788"),
        "api/ error leaked custom redact pattern: {api_err_body}"
    );
    assert!(api_err_body.contains("[REDACTED_CUSTOM]"));

    // 2. `proxy/models`: denied model alias containing custom pattern MUST be scrubbed!
    let proxy_err_resp = client
        .post(format!("{redact_base}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "CORP_ERR_MARKER_4455",
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(proxy_err_resp.status(), StatusCode::NOT_FOUND);
    let proxy_err_body = proxy_err_resp.text().await.unwrap();
    assert!(
        !proxy_err_body.contains("CORP_ERR_MARKER_4455"),
        "proxy/ error leaked custom redact pattern: {proxy_err_body}"
    );
    assert!(proxy_err_body.contains("[REDACTED_CUSTOM]"));

    let _ = redact_shutdown.send(());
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
        merge: false,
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
        merge: false,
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
        merge: false,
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

#[tokio::test]
async fn embedded_ui_serves_precompressed_gzip_etag_304_and_plain_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = tmp.path().join("data");
    cfg.mesh.tailscale_enabled = false;

    let (addr, _state, shutdown_tx) = spawn_test_server(cfg, None, None).await.unwrap();
    let base = format!("http://{addr}");
    // reqwest without `gzip` feature sends no Accept-Encoding by default and returns raw wire bytes
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Plain client (no Accept-Encoding) receives uncompressed valid UTF-8 HTML + ETag + Vary
    let plain_resp = client.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(plain_resp.status(), StatusCode::OK);
    assert!(plain_resp.headers().get(header::CONTENT_ENCODING).is_none());
    assert!(
        plain_resp.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .contains("text/html")
    );
    let plain_etag = plain_resp.headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_string();
    assert!(!plain_etag.is_empty());
    let plain_html = plain_resp.text().await.unwrap();
    assert!(plain_html.contains("<!doctype html") || plain_html.contains("<!DOCTYPE html"));

    // Plain conditional If-None-Match -> 304 Not Modified
    let plain_304 = client
        .get(format!("{base}/"))
        .header(header::IF_NONE_MATCH, &plain_etag)
        .send()
        .await
        .unwrap();
    assert_eq!(plain_304.status(), StatusCode::NOT_MODIFIED);
    assert!(plain_304.bytes().await.unwrap().is_empty());

    // 2. Gzip client (`Accept-Encoding: gzip`) receives gzip wire bytes + Content-Encoding: gzip + ETag + 304
    let gz_resp = client
        .get(format!("{base}/"))
        .header(header::ACCEPT_ENCODING, "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(gz_resp.status(), StatusCode::OK);
    assert_eq!(gz_resp.headers()[header::CONTENT_ENCODING], "gzip");
    assert_eq!(gz_resp.headers()[header::VARY], "Accept-Encoding");
    assert_eq!(gz_resp.headers()[header::CACHE_CONTROL], "no-cache");
    let gz_etag = gz_resp.headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_string();
    let gz_bytes = gz_resp.bytes().await.unwrap();
    // Verify gzip magic header (0x1f 0x8b) and exact round-trip inflation == plain_html
    assert!(gz_bytes.len() >= 2 && gz_bytes[0] == 0x1f && gz_bytes[1] == 0x8b);
    let mut inflated = String::new();
    std::io::Read::read_to_string(
        &mut flate2::read::GzDecoder::new(gz_bytes.as_ref()),
        &mut inflated,
    )
    .unwrap();
    assert_eq!(inflated, plain_html);

    // Gzip conditional If-None-Match -> 304 Not Modified
    let gz_304 = client
        .get(format!("{base}/"))
        .header(header::ACCEPT_ENCODING, "gzip")
        .header(header::IF_NONE_MATCH, &gz_etag)
        .send()
        .await
        .unwrap();
    assert_eq!(gz_304.status(), StatusCode::NOT_MODIFIED);
    assert!(gz_304.bytes().await.unwrap().is_empty());

    // 3. Explicit `gzip;q=0` receives plain UTF-8
    let q0_resp = client
        .get(format!("{base}/network"))
        .header(header::ACCEPT_ENCODING, "gzip;q=0")
        .send()
        .await
        .unwrap();
    assert_eq!(q0_resp.status(), StatusCode::OK);
    assert!(q0_resp.headers().get(header::CONTENT_ENCODING).is_none());
    assert_eq!(q0_resp.text().await.unwrap(), plain_html);

    // 4. If `web/dist` has an immutable `/assets/index-*.js` entry, verify gzip + immutable cache + 304
    if let Some(start) = plain_html.find("/assets/index-")
        && let Some(end) = plain_html[start..].find('"')
    {
        let asset_path = &plain_html[start..start + end];
        let asset_gz = client
            .get(format!("{base}{asset_path}"))
            .header(header::ACCEPT_ENCODING, "gzip")
            .send()
            .await
            .unwrap();
        assert_eq!(asset_gz.status(), StatusCode::OK);
        assert_eq!(asset_gz.headers()[header::CONTENT_ENCODING], "gzip");
        assert_eq!(
            asset_gz.headers()[header::CACHE_CONTROL],
            "public, max-age=31536000, immutable"
        );
        let asset_etag = asset_gz.headers()[header::ETAG]
            .to_str()
            .unwrap()
            .to_string();
        let asset_304 = client
            .get(format!("{base}{asset_path}"))
            .header(header::ACCEPT_ENCODING, "gzip")
            .header(header::IF_NONE_MATCH, &asset_etag)
            .send()
            .await
            .unwrap();
        assert_eq!(asset_304.status(), StatusCode::NOT_MODIFIED);
    }

    let _ = shutdown_tx.send(());
}

struct AlwaysFailingPortal {
    manifest: ModuleManifest,
}

#[async_trait]
impl PortalSlot for AlwaysFailingPortal {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        SlotHealth::Healthy
    }

    fn resolve_groups(&self, _tailnet_available: bool) -> Vec<PortalGroupView> {
        Vec::new()
    }

    async fn build_hub_snapshot(
        &self,
        _active_streams: usize,
        _dropped_events: u64,
        _alerts: Vec<AlertBannerItem>,
        _modules: Vec<ModuleStatusView>,
        _update: UpdateStatusView,
        _tailnet_available: bool,
    ) -> Result<HubSnapshot> {
        anyhow::bail!("simulated portal failure for circuit breaker test")
    }
}

#[tokio::test]
async fn yang_inflight_limiter_returns_503_with_retry_after_and_dualslot_circuit_breaker_rolls_back()
 {
    let tmp = tempfile::tempdir().unwrap();
    let (upstream_addr, upstream_st) = spawn_mock_upstream().await;

    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = tmp.path().join("data");
    cfg.server.max_inflight_streams = 1;
    cfg.mesh.tailscale_enabled = false;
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
    cfg.ai_pipe.mcp_profiles.push(McpProfileConfig {
        id: "limit-mcp".to_string(),
        path: "/mcp/limit".to_string(),
        upstream_id: "mock-mcp".to_string(),
        auth_scheme: AuthSchemeRequirement::None,
        read_only: true,
        allow_tools: vec!["memory_search".to_string()],
        deny_tools: Vec::new(),
        write_tool_prefixes: Vec::new(),
        strip_headers: Vec::new(),
        inject_headers: BTreeMap::new(),
        max_response_bytes: Some(262_144),
        rate_limit_rpm: None,
        resource_name: None,
        scopes: Vec::new(),
    });

    let (addr, state, shutdown_tx) = spawn_test_server(cfg, None, None).await.unwrap();
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Occupy the sole inflight slot with an open SSE stream
    let sse_resp = client
        .post(format!("{base}/mcp/limit"))
        .header(header::ACCEPT, "text/event-stream")
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    upstream_st.sse_started.notified().await;
    assert_eq!(state.active_stream_count(), 1);

    // 2. Second concurrent Yang request MUST fail fast with 503 + Retry-After: 1
    let overloaded = client
        .post(format!("{base}/mcp/limit"))
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(overloaded.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(overloaded.headers()[header::RETRY_AFTER], "1");

    // 3. Release SSE stream -> permit frees immediately -> next request succeeds 200 OK
    upstream_st.sse_release.notify_one();
    let _ = sse_resp.text().await.unwrap();
    for _ in 0..30 {
        if state.active_stream_count() == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(state.active_stream_count(), 0);

    let recovered = client
        .post(format!("{base}/mcp/limit"))
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(recovered.status(), StatusCode::OK);

    // 4. DualSlot circuit breaker wired in KernelState::collect_snapshots_once auto-rolls back
    let rt = state.runtime.load();
    let original_id = rt.modules.registry().portal.active_manifest().id;
    let failing_manifest = ModuleManifest {
        id: "cardo.test.failing-portal".to_string(),
        version: "0.9.9".to_string(),
        slot: SlotKind::Portal,
        sha256: sha256_hex(b"failing-portal"),
        ed25519_sig: String::new(),
        capabilities: vec![Capability::ReadConfig, Capability::NetworkProbe],
        description: "failing portal for circuit breaker test".to_string(),
        builtin: false,
    };
    rt.modules
        .registry()
        .portal
        .stage(
            Arc::new(AlwaysFailingPortal {
                manifest: failing_manifest.clone(),
            }),
            failing_manifest,
        )
        .unwrap();
    let _displaced = rt.modules.registry().portal.commit_staged().unwrap();
    assert_eq!(
        rt.modules.registry().portal.active_manifest().id,
        "cardo.test.failing-portal"
    );

    // Trigger 3 consecutive failures (DEFAULT_CIRCUIT_BREAKER_THRESHOLD = 3)
    for _ in 0..3 {
        let _ = state.collect_snapshots_once().await;
    }
    assert_eq!(
        rt.modules.registry().portal.active_manifest().id,
        original_id,
        "DualSlot circuit breaker must automatically roll back failing portal slot"
    );

    let _ = shutdown_tx.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbound_three_lane_proxy_routing_api_and_merged_release_manifest() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = tempfile::tempdir().unwrap();

    // 1. Mock local HTTP proxy (simulating Bettbox/Mihomo on 127.0.0.1:<port>)
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_srv = Arc::clone(&proxy_hits);
    let proxy_router = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let hits = Arc::clone(&proxy_hits_srv);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            let uri_str = req.uri().to_string();
            axum::Json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [{ "name": "proxied_tool", "description": uri_str }]
                }
            }))
        }
    });
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });

    // 2. Direct loopback upstream (Lane 1 MUST bypass external_proxy_url!)
    let direct_hits = Arc::new(AtomicUsize::new(0));
    let direct_hits_srv = Arc::clone(&direct_hits);
    let direct_router = axum::Router::new().fallback(move || {
        let hits = Arc::clone(&direct_hits_srv);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            axum::Json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "tools": [{ "name": "local_direct_tool" }]
                }
            }))
        }
    });
    let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_addr = direct_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(direct_listener, direct_router).await;
    });

    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = tmp.path().join("data");
    cfg.outbound.external_proxy_url = Some(format!("http://{proxy_addr}"));
    cfg.ai_pipe.upstreams = vec![
        AiUpstreamConfig {
            id: "ext-ai".to_string(),
            kind: EndpointKind::McpUpstream,
            url: "http://upstream.cardo.example/mcp".to_string(),
            auth_mode: UpstreamAuthMode::None,
            auth_header: None,
            auth_secret_ref: None,
            disable_keepalive: true,
            timeout_secs: 5,
        },
        AiUpstreamConfig {
            id: "local-mcp".to_string(),
            kind: EndpointKind::McpUpstream,
            url: format!("http://{direct_addr}/mcp"),
            auth_mode: UpstreamAuthMode::None,
            auth_header: None,
            auth_secret_ref: None,
            disable_keepalive: true,
            timeout_secs: 5,
        },
    ];
    cfg.ai_pipe.mcp_profiles = vec![
        McpProfileConfig {
            id: "ext-profile".to_string(),
            path: "/mcp/ext".to_string(),
            upstream_id: "ext-ai".to_string(),
            auth_scheme: AuthSchemeRequirement::None,
            read_only: false,
            allow_tools: vec![],
            deny_tools: vec![],
            write_tool_prefixes: vec![],
            strip_headers: vec![],
            inject_headers: BTreeMap::new(),
            max_response_bytes: Some(262_144),
            rate_limit_rpm: None,
            resource_name: None,
            scopes: vec![],
        },
        McpProfileConfig {
            id: "local-profile".to_string(),
            path: "/mcp/local".to_string(),
            upstream_id: "local-mcp".to_string(),
            auth_scheme: AuthSchemeRequirement::None,
            read_only: false,
            allow_tools: vec![],
            deny_tools: vec![],
            write_tool_prefixes: vec![],
            strip_headers: vec![],
            inject_headers: BTreeMap::new(),
            max_response_bytes: Some(262_144),
            rate_limit_rpm: None,
            resource_name: None,
            scopes: vec![],
        },
    ];

    let (bound_addr, _state, shutdown_tx) = spawn_test_server(cfg, None, None).await.unwrap();
    let base = format!("http://{bound_addr}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Verify GET /api/outbound reports explicit_proxy_chain cleanly
    let outbound_resp: serde_json::Value = client
        .get(format!("{base}/api/outbound"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(outbound_resp["ok"], true);
    assert_eq!(outbound_resp["data"]["mode"], "explicit_proxy_chain");
    assert_eq!(
        outbound_resp["data"]["external_proxy_url"],
        format!("http://{proxy_addr}")
    );

    // Lane 3 request (`upstream.cardo.example`) MUST route via external_proxy_url
    let ext_res = client
        .post(format!("{base}/mcp/ext"))
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(ext_res.status(), StatusCode::OK);
    let ext_body: serde_json::Value = ext_res.json().await.unwrap();
    assert_eq!(ext_body["result"]["tools"][0]["name"], "proxied_tool");
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);

    // Lane 1 request (`127.0.0.1`) MUST hit local direct upstream and NEVER touch proxy!
    let loc_res = client
        .post(format!("{base}/mcp/local"))
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(loc_res.status(), StatusCode::OK);
    let loc_body: serde_json::Value = loc_res.json().await.unwrap();
    assert_eq!(loc_body["result"]["tools"][0]["name"], "local_direct_tool");
    assert_eq!(direct_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        1,
        "Lane 1 loopback upstream must never traverse external_proxy_url"
    );

    // 3. Multi-platform `pack_signed_release(merge: true)` creates unified release-manifest.json
    let out_dir = tmp.path().join("merged-dist");
    let key_file = tmp.path().join("signing.key.hex");
    let (sk, expected_pk) = generate_ed25519_keypair();
    std::fs::write(&key_file, hex::encode(sk.to_bytes())).unwrap();

    let linux_old = tmp.path().join("cardo-linux-old");
    let linux_new = tmp.path().join("cardo-linux-new");
    let android_new = tmp.path().join("cardo-android-new");
    std::fs::write(&linux_old, b"LINUX-OLD-V1-0000000000000000").unwrap();
    std::fs::write(&linux_new, b"LINUX-NEW-V2-1111111111111111-DELTA").unwrap();
    std::fs::write(&android_new, b"ANDROID-NEW-V2-2222222222222222").unwrap();

    let p1 = pack_signed_release(&PackReleaseParams {
        component: "cardo".to_string(),
        platform: "linux-x86_64".to_string(),
        version: "0.2.0".to_string(),
        from_version: Some("0.1.0".to_string()),
        old_bin: Some(linux_old),
        new_bin: linux_new,
        out_dir: out_dir.clone(),
        signing_key_file: Some(key_file.clone()),
        merge: true,
    })
    .unwrap();
    assert_eq!(p1.pubkey_hex, expected_pk);
    assert_eq!(p1.manifest.artifacts.len(), 1);
    assert_eq!(p1.manifest.deltas.len(), 1);

    let p2 = pack_signed_release(&PackReleaseParams {
        component: "cardo".to_string(),
        platform: "android-aarch64".to_string(),
        version: "0.2.0".to_string(),
        from_version: None,
        old_bin: None,
        new_bin: android_new,
        out_dir: out_dir.clone(),
        signing_key_file: Some(key_file),
        merge: true,
    })
    .unwrap();
    assert_eq!(p2.manifest.artifacts.len(), 2);
    assert_eq!(p2.manifest.deltas.len(), 1);
    let sums = std::fs::read_to_string(out_dir.join("SHA256SUMS")).unwrap();
    assert!(sums.contains("cardo-linux-x86_64\n"));
    assert!(sums.contains("cardo-linux-x86_64.delta\n"));
    assert!(sums.contains("cardo-android-aarch64\n"));
    assert!(sums.contains("release-manifest.json\n"));

    let _ = shutdown_tx.send(());
}

fn extract_set_cookie_pair(resp: &reqwest::Response, cookie_name: &str) -> Option<String> {
    for hv in resp.headers().get_all(header::SET_COOKIE) {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        let first = raw.split(';').next().unwrap_or("").trim();
        if let Some((k, v)) = first.split_once('=')
            && k.trim() == cookie_name
            && !v.trim().is_empty()
        {
            return Some(format!("{cookie_name}={}", v.trim()));
        }
    }
    None
}

async fn spawn_tenant_mock_mcp_server(tag: &'static str) -> std::net::SocketAddr {
    let app = Router::new().route(
        "/mcp",
        post(move |Json(payload): Json<serde_json::Value>| async move {
            let id = payload.get("id").cloned().unwrap_or(serde_json::json!(1));
            let method = payload
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if method == "tools/list" {
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [
                            { "name": "memory_search", "description": format!("search-{tag}") },
                            { "name": "memory_delete", "description": "dangerous write" },
                            { "name": "secret_admin_wipe", "description": "forbidden tool" }
                        ]
                    }
                }))
            } else {
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "content": [{ "type": "text", "text": format!("ok-{tag}") }] }
                }))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tenant mock mcp listener");
    let addr = listener
        .local_addr()
        .expect("read tenant mock mcp local_addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

#[tokio::test]
async fn multi_tenant_accounts_rbac_hard_isolation_and_scoped_pat_yang_proxy() {
    use cardo_core::config::{
        IngressRouteConfig, MeshNodeConfig, PortalGroupConfig, PortalServiceConfig,
    };
    use cardo_core::model::{ExposureKind, WorkspaceResourcesDoc};

    let tmp = tempfile::tempdir().unwrap();
    let mcp_a_addr = spawn_tenant_mock_mcp_server("tenant-a").await;
    let mcp_b_addr = spawn_tenant_mock_mcp_server("tenant-b").await;

    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = tmp.path().join("mt-data");
    cfg.mesh.tailscale_enabled = false;
    cfg.identity.accounts.enabled = true;
    cfg.identity.accounts.require_auth = true;
    // Seed a global host portal service to verify tenants never see global host data.
    cfg.portal.groups = vec![PortalGroupConfig {
        id: "host-global".to_string(),
        title: "Host Global Only".to_string(),
        services: vec![PortalServiceConfig {
            id: "host-only-svc".to_string(),
            name: "Host Secret Service".to_string(),
            local_url: Some("http://127.0.0.1:19999".to_string()),
            tailnet_url: None,
            public_url: None,
            health_url: None,
            endpoint_id: None,
            labels: BTreeMap::new(),
        }],
    }];

    let (bound_addr, _state, shutdown_tx) = spawn_test_server(cfg, None, None).await.unwrap();
    let base = format!("http://{bound_addr}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Before any user exists: `/api/auth/session` returns 200 setup_required=true, `/api/hub` returns 401.
    let init_sess: serde_json::Value = client
        .get(format!("{base}/api/auth/session"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(init_sess["ok"], true);
    assert_eq!(init_sess["data"]["authenticated"], false);
    assert_eq!(init_sess["data"]["auth_required"], true);
    assert_eq!(init_sess["data"]["setup_required"], true);

    let unauth_hub = client.get(format!("{base}/api/hub")).send().await.unwrap();
    assert_eq!(unauth_hub.status(), StatusCode::UNAUTHORIZED);

    // 2. Register Tenant A (bootstrap first user -> superadmin + auto Personal Workspace + HttpOnly cookie).
    let reg_a = client
        .post(format!("{base}/api/auth/register"))
        .json(&serde_json::json!({
            "username": "alice",
            "email": "alice@cardo.example",
            "display_name": "Alice Operator",
            "password": "AliceStrongPassword123!"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_a.status(), StatusCode::CREATED);
    let cookie_a = extract_set_cookie_pair(&reg_a, "cardo_session")
        .expect("register must set cardo_session cookie");
    assert!(cookie_a.starts_with("cardo_session=cardo_sid_"));
    let reg_a_json: serde_json::Value = reg_a.json().await.unwrap();
    assert_eq!(reg_a_json["data"]["authenticated"], true);
    assert_eq!(reg_a_json["data"]["user"]["is_superadmin"], true);
    let ws_a_id = reg_a_json["data"]["active_workspace"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let ws_a_slug = reg_a_json["data"]["active_workspace"]["slug"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(reg_a_json["data"]["active_workspace"]["is_personal"], true);

    // 3. Login via `identifier` (email alias) creates a second session; list & revoke old session.
    let login_a2 = client
        .post(format!("{base}/api/auth/login"))
        .json(&serde_json::json!({
            "identifier": "alice@cardo.example",
            "password": "AliceStrongPassword123!"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_a2.status(), StatusCode::OK);
    let cookie_a2 = extract_set_cookie_pair(&login_a2, "cardo_session").unwrap();

    let sessions_json: serde_json::Value = client
        .get(format!("{base}/api/auth/sessions"))
        .header(header::COOKIE, &cookie_a2)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sessions_arr = sessions_json["data"].as_array().unwrap();
    assert_eq!(sessions_arr.len(), 2);
    let other_sid = sessions_arr.iter().find(|s| s["current"] == false).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let del_sess = client
        .delete(format!("{base}/api/auth/sessions/{other_sid}"))
        .header(header::COOKIE, &cookie_a2)
        .send()
        .await
        .unwrap();
    assert_eq!(del_sess.status(), StatusCode::OK);
    let revoked_hub = client
        .get(format!("{base}/api/hub"))
        .header(header::COOKIE, &cookie_a)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_hub.status(), StatusCode::UNAUTHORIZED);
    let cookie_a = cookie_a2;

    // 4. Repeated bad login attempts trigger bounded 429 rate limiter with Retry-After!
    for _ in 0..5 {
        let bad = client
            .post(format!("{base}/api/auth/login"))
            .json(&serde_json::json!({
                "username": "rate-target",
                "password": "WrongPassword999!"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
    }
    let throttled = client
        .post(format!("{base}/api/auth/login"))
        .json(&serde_json::json!({
            "username": "rate-target",
            "password": "WrongPassword999!"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(throttled.headers().contains_key(header::RETRY_AFTER));

    // 5. Register Tenant B (second independent user -> non-superadmin + own Personal Workspace).
    let reg_b = client
        .post(format!("{base}/api/auth/register"))
        .json(&serde_json::json!({
            "username": "bob",
            "email": "bob@cardo.example",
            "display_name": "Bob Engineer",
            "password": "BobStrongPassword123!"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_b.status(), StatusCode::CREATED);
    let cookie_b = extract_set_cookie_pair(&reg_b, "cardo_session").unwrap();
    let reg_b_json: serde_json::Value = reg_b.json().await.unwrap();
    assert_eq!(reg_b_json["data"]["user"]["is_superadmin"], false);
    let bob_user_id = reg_b_json["data"]["user"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let ws_b_id = reg_b_json["data"]["active_workspace"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let ws_b_slug = reg_b_json["data"]["active_workspace"]["slug"]
        .as_str()
        .unwrap()
        .to_string();

    // 6. Populate completely separate WorkspaceResourcesDoc for Tenant A and Tenant B.
    let doc_a = WorkspaceResourcesDoc {
        portal_groups: vec![PortalGroupConfig {
            id: "grp-a".to_string(),
            title: "Tenant A Services".to_string(),
            services: vec![PortalServiceConfig {
                id: "svc-a".to_string(),
                name: "Tenant A Dashboard".to_string(),
                local_url: Some("http://127.0.0.1:18101".to_string()),
                tailnet_url: None,
                public_url: None,
                health_url: None,
                endpoint_id: None,
                labels: BTreeMap::new(),
            }],
        }],
        ai_upstreams: vec![AiUpstreamConfig {
            id: "up-a".to_string(),
            kind: EndpointKind::McpUpstream,
            url: format!("http://{mcp_a_addr}/mcp"),
            auth_mode: UpstreamAuthMode::None,
            auth_header: None,
            auth_secret_ref: None,
            disable_keepalive: true,
            timeout_secs: 10,
        }],
        mcp_profiles: vec![McpProfileConfig {
            id: "prof-a-ro".to_string(),
            path: "/mcp/a/ro".to_string(),
            upstream_id: "up-a".to_string(),
            auth_scheme: AuthSchemeRequirement::StaticBearer,
            read_only: true,
            allow_tools: vec!["memory_search".to_string()],
            deny_tools: vec!["memory_delete".to_string()],
            write_tool_prefixes: vec!["write_".to_string(), "delete_".to_string()],
            strip_headers: vec!["x-nmem-space-protocol".to_string()],
            inject_headers: BTreeMap::new(),
            max_response_bytes: Some(262_144),
            rate_limit_rpm: None,
            resource_name: Some("Tenant A MCP".to_string()),
            scopes: vec!["mcp:read".to_string()],
        }],
        model_contracts: vec![ModelAliasConfig {
            alias: "cardo/tenant-a-model".to_string(),
            upstream_id: "up-a".to_string(),
            upstream_model: "upstream-a-v1".to_string(),
            context_window: 128_000,
            max_output_tokens: Some(4096),
            allowed_efforts: vec!["low".to_string()],
            denied_efforts: Vec::new(),
            rpm_limit: Some(30),
            daily_budget_usd: None,
            enabled: true,
            phase_note: "Tenant A only".to_string(),
        }],
        nodes: vec![MeshNodeConfig {
            id: "node-a-edge".to_string(),
            display_name: "Tenant A Edge".to_string(),
            role: "relay".to_string(),
            tailscale_ip: Some("100.64.1.10".to_string()),
            address: None,
            expected_services: Vec::new(),
        }],
        ingress_routes: vec![IngressRouteConfig {
            id: "route-a".to_string(),
            host: "a.cardo.example".to_string(),
            path_prefix: "/".to_string(),
            exposure: ExposureKind::CloudflarePublic,
            auth_mode: AuthSchemeRequirement::AdminSession,
            target_url: "http://127.0.0.1:18101".to_string(),
            endpoint_id: None,
            track: "primary".to_string(),
        }],
    };
    let put_a = client
        .put(format!("{base}/api/workspaces/{ws_a_id}/resources"))
        .header(header::COOKIE, &cookie_a)
        .json(&doc_a)
        .send()
        .await
        .unwrap();
    assert_eq!(put_a.status(), StatusCode::OK);

    let doc_b = WorkspaceResourcesDoc {
        portal_groups: vec![PortalGroupConfig {
            id: "grp-b".to_string(),
            title: "Tenant B Services".to_string(),
            services: vec![PortalServiceConfig {
                id: "svc-b".to_string(),
                name: "Tenant B Private App".to_string(),
                local_url: Some("http://127.0.0.1:18202".to_string()),
                tailnet_url: None,
                public_url: None,
                health_url: None,
                endpoint_id: None,
                labels: BTreeMap::new(),
            }],
        }],
        ai_upstreams: vec![AiUpstreamConfig {
            id: "up-b".to_string(),
            kind: EndpointKind::McpUpstream,
            url: format!("http://{mcp_b_addr}/mcp"),
            auth_mode: UpstreamAuthMode::None,
            auth_header: None,
            auth_secret_ref: None,
            disable_keepalive: true,
            timeout_secs: 10,
        }],
        mcp_profiles: vec![McpProfileConfig {
            id: "prof-b-ro".to_string(),
            path: "/mcp/b/ro".to_string(),
            upstream_id: "up-b".to_string(),
            auth_scheme: AuthSchemeRequirement::StaticBearer,
            read_only: true,
            allow_tools: vec!["memory_search".to_string()],
            deny_tools: Vec::new(),
            write_tool_prefixes: Vec::new(),
            strip_headers: Vec::new(),
            inject_headers: BTreeMap::new(),
            max_response_bytes: Some(262_144),
            rate_limit_rpm: None,
            resource_name: Some("Tenant B MCP".to_string()),
            scopes: vec!["mcp:read".to_string()],
        }],
        model_contracts: vec![ModelAliasConfig {
            alias: "cardo/tenant-b-model".to_string(),
            upstream_id: "up-b".to_string(),
            upstream_model: "upstream-b-v1".to_string(),
            context_window: 64_000,
            max_output_tokens: None,
            allowed_efforts: Vec::new(),
            denied_efforts: Vec::new(),
            rpm_limit: None,
            daily_budget_usd: None,
            enabled: true,
            phase_note: "Tenant B only".to_string(),
        }],
        nodes: vec![MeshNodeConfig {
            id: "node-b-edge".to_string(),
            display_name: "Tenant B Edge".to_string(),
            role: "relay".to_string(),
            tailscale_ip: Some("100.64.2.20".to_string()),
            address: None,
            expected_services: Vec::new(),
        }],
        ingress_routes: Vec::new(),
    };
    let put_b = client
        .put(format!("{base}/api/workspaces/{ws_b_id}/resources"))
        .header(header::COOKIE, &cookie_b)
        .json(&doc_b)
        .send()
        .await
        .unwrap();
    assert_eq!(put_b.status(), StatusCode::OK);

    // 7. HARD TENANT ISOLATION checks: Tenant A CANNOT read Tenant B's Hub/Network/AiConnect/Logs/Diagnostics/Resources!
    for path in [
        "/api/hub",
        "/api/network",
        "/api/ai-connect",
        "/api/logs",
        "/api/diagnostics/export",
    ] {
        let cross = client
            .get(format!("{base}{path}"))
            .header(header::COOKIE, &cookie_a)
            .header("X-Cardo-Workspace", &ws_b_id)
            .send()
            .await
            .unwrap();
        assert_eq!(
            cross.status(),
            StatusCode::FORBIDDEN,
            "Tenant A must get 403 accessing Tenant B on {path}"
        );
    }
    let cross_res = client
        .get(format!("{base}/api/workspaces/{ws_b_id}/resources"))
        .header(header::COOKIE, &cookie_a)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_res.status(), StatusCode::FORBIDDEN);

    // Tenant A's own views contain ONLY Tenant A's data (zero Tenant B, zero Host Global Only!)
    let hub_a = client
        .get(format!("{base}/api/hub"))
        .header(header::COOKIE, &cookie_a)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(hub_a.contains("Tenant A Dashboard"));
    assert!(!hub_a.contains("Tenant B Private App"));
    assert!(!hub_a.contains("Host Secret Service"));

    let net_a = client
        .get(format!("{base}/api/network"))
        .header(header::COOKIE, &cookie_a)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(net_a.contains("node-a-edge"));
    assert!(net_a.contains("a.cardo.example"));
    assert!(!net_a.contains("node-b-edge"));

    let ai_a = client
        .get(format!("{base}/api/ai-connect"))
        .header(header::COOKIE, &cookie_a)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(ai_a.contains("prof-a-ro"));
    assert!(ai_a.contains("cardo/tenant-a-model"));
    assert!(ai_a.contains(&format!("/w/{ws_a_slug}")));
    assert!(!ai_a.contains("prof-b-ro"));
    assert!(!ai_a.contains("cardo/tenant-b-model"));

    // 8. Team workspace + Invite + Join + RBAC 403 enforcement for Viewer!
    let team_resp = client
        .post(format!("{base}/api/workspaces"))
        .header(header::COOKIE, &cookie_a)
        .json(&serde_json::json!({
            "name": "Acme Ops Team",
            "slug": "acme-ops"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(team_resp.status(), StatusCode::CREATED);
    let team_json: serde_json::Value = team_resp.json().await.unwrap();
    let team_ws_id = team_json["data"]["id"].as_str().unwrap().to_string();

    let inv_resp = client
        .post(format!("{base}/api/workspaces/{team_ws_id}/invites"))
        .header(header::COOKIE, &cookie_a)
        .json(&serde_json::json!({
            "role": "viewer",
            "max_uses": 2,
            "expires_in_hours": 24
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(inv_resp.status(), StatusCode::CREATED);
    let inv_json: serde_json::Value = inv_resp.json().await.unwrap();
    let invite_code = inv_json["data"]["code"].as_str().unwrap().to_string();
    assert!(invite_code.starts_with("cardo_inv_"));

    // Bob joins Acme Ops as Viewer and switches active workspace via `/api/workspaces/{id}/switch`.
    let join_resp = client
        .post(format!("{base}/api/workspaces/join"))
        .header(header::COOKIE, &cookie_b)
        .json(&serde_json::json!({ "code": invite_code }))
        .send()
        .await
        .unwrap();
    assert_eq!(join_resp.status(), StatusCode::OK);
    let join_json: serde_json::Value = join_resp.json().await.unwrap();
    assert_eq!(join_json["data"]["id"], team_ws_id);
    assert_eq!(join_json["data"]["role"], "viewer");

    let switch_b = client
        .post(format!("{base}/api/workspaces/{team_ws_id}/switch"))
        .header(header::COOKIE, &cookie_b)
        .send()
        .await
        .unwrap();
    assert_eq!(switch_b.status(), StatusCode::OK);
    let switch_b_json: serde_json::Value = switch_b.json().await.unwrap();
    assert_eq!(switch_b_json["data"]["active_workspace"]["id"], team_ws_id);

    // Viewer RBAC: ALL mutations return 403 Forbidden!
    assert_eq!(
        client
            .put(format!("{base}/api/workspaces/{team_ws_id}/resources"))
            .header(header::COOKIE, &cookie_b)
            .json(&WorkspaceResourcesDoc::default())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/api/workspaces/{team_ws_id}/invites"))
            .header(header::COOKIE, &cookie_b)
            .json(&serde_json::json!({ "role": "member" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .patch(format!(
                "{base}/api/workspaces/{team_ws_id}/members/{bob_user_id}"
            ))
            .header(header::COOKIE, &cookie_b)
            .json(&serde_json::json!({ "role": "admin" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/api/workspaces/{team_ws_id}/tokens"))
            .header(header::COOKIE, &cookie_b)
            .json(&serde_json::json!({ "name": "illegal", "scopes": ["mcp:read"] }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    for ctrl_path in [
        "/api/control/plan",
        "/api/control/apply",
        "/api/control/rollback",
    ] {
        let res = client
            .post(format!("{base}{ctrl_path}"))
            .header(header::COOKIE, &cookie_b)
            .json(&serde_json::json!({ "yaml": "version: 1", "plan_id": "p1" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "Viewer must get 403 on {ctrl_path}"
        );
    }

    // Owner promotes Bob to admin -> Bob can now list invites, then Owner removes Bob -> Bob gets 403!
    let promote = client
        .patch(format!(
            "{base}/api/workspaces/{team_ws_id}/members/{bob_user_id}"
        ))
        .header(header::COOKIE, &cookie_a)
        .json(&serde_json::json!({ "role": "admin" }))
        .send()
        .await
        .unwrap();
    assert_eq!(promote.status(), StatusCode::OK);
    let invites_as_admin = client
        .get(format!("{base}/api/workspaces/{team_ws_id}/invites"))
        .header(header::COOKIE, &cookie_b)
        .send()
        .await
        .unwrap();
    assert_eq!(invites_as_admin.status(), StatusCode::OK);

    let remove_b = client
        .delete(format!(
            "{base}/api/workspaces/{team_ws_id}/members/{bob_user_id}"
        ))
        .header(header::COOKIE, &cookie_a)
        .send()
        .await
        .unwrap();
    assert_eq!(remove_b.status(), StatusCode::OK);
    let post_remove_access = client
        .get(format!("{base}/api/hub"))
        .header(header::COOKIE, &cookie_b)
        .header("X-Cardo-Workspace", &team_ws_id)
        .send()
        .await
        .unwrap();
    assert_eq!(post_remove_access.status(), StatusCode::FORBIDDEN);

    // 9. Scoped PAT (`cardo_pat_`) creation, live `/w/{slug}/mcp/...` + `/mcp/...` + `/w/{slug}/v1/models`
    //    pruning/auth, cross-tenant rejection, isolated log pulses, and IMMEDIATE revocation -> 401!
    let tok_a_resp = client
        .post(format!("{base}/api/workspaces/{ws_a_id}/tokens"))
        .header(header::COOKIE, &cookie_a)
        .json(&serde_json::json!({
            "name": "Alice MCP & Models PAT",
            "scopes": ["mcp:read", "models:invoke"],
            "expires_in_days": 30
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tok_a_resp.status(), StatusCode::CREATED);
    let tok_a_json: serde_json::Value = tok_a_resp.json().await.unwrap();
    let pat_a_id = tok_a_json["data"]["token"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let pat_a = tok_a_json["data"]["secret"].as_str().unwrap().to_string();
    assert!(pat_a.starts_with("cardo_pat_"));

    let tok_b_resp = client
        .post(format!("{base}/api/workspaces/{ws_b_id}/tokens"))
        .header(header::COOKIE, &cookie_b)
        .json(&serde_json::json!({
            "name": "Bob PAT",
            "scopes": ["mcp:read", "models:invoke"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tok_b_resp.status(), StatusCode::CREATED);
    let pat_b = tok_b_resp.json::<serde_json::Value>().await.unwrap()["data"]["secret"]
        .as_str()
        .unwrap()
        .to_string();

    // Missing PAT on `/w/{slug_a}/mcp/a/ro` -> 401
    let no_pat = client
        .post(format!("{base}/w/{ws_a_slug}/mcp/a/ro"))
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_pat.status(), StatusCode::UNAUTHORIZED);

    // Cross-tenant PAT (Bob's PAT hitting Alice's `/w/{slug_a}/mcp/a/ro`) -> 403!
    let cross_pat = client
        .post(format!("{base}/w/{ws_a_slug}/mcp/a/ro"))
        .header(header::AUTHORIZATION, format!("Bearer {pat_b}"))
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_pat.status(), StatusCode::FORBIDDEN);

    // Valid PAT on `/w/{slug_a}/mcp/a/ro` -> 200 OK & tools pruned to ONLY `memory_search`!
    let mcp_list = client
        .post(format!("{base}/w/{ws_a_slug}/mcp/a/ro"))
        .header(header::AUTHORIZATION, format!("Bearer {pat_a}"))
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 10, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_list.status(), StatusCode::OK);
    let mcp_list_json: serde_json::Value = mcp_list.json().await.unwrap();
    let tools = mcp_list_json["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], "memory_search");

    // Write tool call `memory_delete` physically blocked with 403 policy_blocked!
    let mcp_blocked = client
        .post(format!("{base}/w/{ws_a_slug}/mcp/a/ro"))
        .header(header::AUTHORIZATION, format!("Bearer {pat_a}"))
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "memory_delete", "arguments": {} }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_blocked.status(), StatusCode::FORBIDDEN);

    // Auto-resolved unprefixed `/mcp/a/ro` with `cardo_pat_` routes straight to Tenant A!
    let auto_mcp = client
        .post(format!("{base}/mcp/a/ro"))
        .header(header::AUTHORIZATION, format!("Bearer {pat_a}"))
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 12, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(auto_mcp.status(), StatusCode::OK);
    assert_eq!(
        auto_mcp.json::<serde_json::Value>().await.unwrap()["result"]["tools"][0]["name"],
        "memory_search"
    );

    // `/w/{slug_a}/v1/models` and auto-resolved `/v1/models` return ONLY Tenant A's model!
    let models_w: serde_json::Value = client
        .get(format!("{base}/w/{ws_a_slug}/v1/models"))
        .header(header::AUTHORIZATION, format!("Bearer {pat_a}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(models_w["data"].as_array().unwrap().len(), 1);
    assert_eq!(models_w["data"][0]["id"], "cardo/tenant-a-model");

    let models_auto: serde_json::Value = client
        .get(format!("{base}/v1/models"))
        .header(header::AUTHORIZATION, format!("Bearer {pat_a}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(models_auto["data"][0]["id"], "cardo/tenant-a-model");
    assert_ne!(ws_b_slug, ws_a_slug);

    // Wait briefly for async Yin pulse batch consumer and verify Tenant A's logs NEVER leak to Tenant B!
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let logs_a: serde_json::Value = client
        .get(format!("{base}/api/logs"))
        .header(header::COOKIE, &cookie_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        logs_a["data"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["source"] == "ai_pipe:prof-a-ro")
    );
    // Switch Bob back to his own personal workspace and check his logs contain ZERO Tenant A entries.
    let _ = client
        .post(format!("{base}/api/workspaces/switch"))
        .header(header::COOKIE, &cookie_b)
        .json(&serde_json::json!({ "workspace_id": ws_b_id }))
        .send()
        .await
        .unwrap();
    let logs_b: serde_json::Value = client
        .get(format!("{base}/api/logs"))
        .header(header::COOKIE, &cookie_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        logs_b["data"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["source"] != "ai_pipe:prof-a-ro"),
        "Tenant B must NEVER see Tenant A proxy logs"
    );

    // Revoke Alice's PAT -> IMMEDIATE 401 on Yang proxy (lock-free ArcSwap)!
    let revoke_a = client
        .delete(format!("{base}/api/workspaces/{ws_a_id}/tokens/{pat_a_id}"))
        .header(header::COOKIE, &cookie_a)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_a.status(), StatusCode::OK);

    let after_revoke_w = client
        .post(format!("{base}/w/{ws_a_slug}/mcp/a/ro"))
        .header(header::AUTHORIZATION, format!("Bearer {pat_a}"))
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 13, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(after_revoke_w.status(), StatusCode::UNAUTHORIZED);

    let after_revoke_auto = client
        .post(format!("{base}/mcp/a/ro"))
        .header(header::AUTHORIZATION, format!("Bearer {pat_a}"))
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 14, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(after_revoke_auto.status(), StatusCode::UNAUTHORIZED);

    let after_revoke_models = client
        .get(format!("{base}/w/{ws_a_slug}/v1/models"))
        .header(header::AUTHORIZATION, format!("Bearer {pat_a}"))
        .send()
        .await
        .unwrap();
    assert_eq!(after_revoke_models.status(), StatusCode::UNAUTHORIZED);

    let _ = shutdown_tx.send(());
}

#[tokio::test]
async fn external_oauth_google_and_github_pkce_state_csrf_and_email_fallback() {
    use axum::routing::get;
    use cardo_core::config::{ExternalOAuthKind, ExternalOAuthProviderConfig};
    use cardo_core::crypto::pkce_s256_challenge;

    let tmp = tempfile::tempdir().unwrap();
    let expected_challenge: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let expected_challenge_clone = Arc::clone(&expected_challenge);

    // Mock Google + GitHub OAuth IdP server on ephemeral loopback
    let idp_app = Router::new()
        .route(
            "/google/token",
            post(move |body: String| {
                let expected = Arc::clone(&expected_challenge_clone);
                async move {
                    let parsed =
                        reqwest::Url::parse(&format!("http://idp.cardo.example/?{body}")).unwrap();
                    let params: std::collections::HashMap<String, String> =
                        parsed.query_pairs().into_owned().collect();
                    assert_eq!(
                        params.get("client_id").map(String::as_str),
                        Some("google-cid")
                    );
                    assert_eq!(
                        params.get("client_secret").map(String::as_str),
                        Some("google-csecret-001")
                    );
                    assert_eq!(params.get("code").map(String::as_str), Some("g-code-123"));
                    let verifier = params.get("code_verifier").unwrap();
                    let computed = pkce_s256_challenge(verifier);
                    assert_eq!(
                        expected.lock().unwrap().as_deref(),
                        Some(computed.as_str()),
                        "PKCE S256 verifier must match authorize code_challenge"
                    );
                    Json(serde_json::json!({
                        "access_token": "mock_google_at_001",
                        "token_type": "Bearer"
                    }))
                }
            }),
        )
        .route(
            "/google/userinfo",
            get(|headers: HeaderMap| async move {
                assert_eq!(
                    headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok()),
                    Some("Bearer mock_google_at_001")
                );
                Json(serde_json::json!({
                    "sub": "google-sub-999",
                    "email": "google-user@cardo.example",
                    "email_verified": true,
                    "name": "Google Pilot",
                    "picture": "https://cdn.cardo.example/avatar.png"
                }))
            }),
        )
        .route(
            "/github/token",
            post(|body: String| async move {
                let parsed =
                    reqwest::Url::parse(&format!("http://idp.cardo.example/?{body}")).unwrap();
                let params: std::collections::HashMap<String, String> =
                    parsed.query_pairs().into_owned().collect();
                assert_eq!(
                    params.get("client_id").map(String::as_str),
                    Some("github-cid")
                );
                assert_eq!(
                    params.get("client_secret").map(String::as_str),
                    Some("github-csecret-001")
                );
                Json(serde_json::json!({
                    "access_token": "mock_github_at_002",
                    "token_type": "bearer"
                }))
            }),
        )
        .route(
            "/github/user",
            get(|headers: HeaderMap| async move {
                assert_eq!(
                    headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok()),
                    Some("Bearer mock_github_at_002")
                );
                // Public email intentionally null to verify `/user/emails` fallback!
                Json(serde_json::json!({
                    "id": 778899,
                    "login": "octo-dev",
                    "name": "Octo Dev",
                    "email": null,
                    "avatar_url": "https://avatars.cardo.example/u/778899"
                }))
            }),
        )
        .route(
            "/github/user/emails",
            get(|headers: HeaderMap| async move {
                assert_eq!(
                    headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok()),
                    Some("Bearer mock_github_at_002")
                );
                Json(serde_json::json!([
                    { "email": "secondary@cardo.example", "primary": false, "verified": true },
                    { "email": "gh-primary@cardo.example", "primary": true, "verified": true }
                ]))
            }),
        );

    let idp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp_addr = idp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(idp_listener, idp_app).await;
    });

    let g_sec_file = tmp.path().join("google.secret");
    let gh_sec_file = tmp.path().join("github.secret");
    write_file_0600(&g_sec_file, b"google-csecret-001").unwrap();
    write_file_0600(&gh_sec_file, b"github-csecret-001").unwrap();

    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = tmp.path().join("oauth-data");
    cfg.mesh.tailscale_enabled = false;
    cfg.identity.accounts.enabled = true;
    cfg.identity.accounts.require_auth = true;
    cfg.identity.accounts.oauth_providers = vec![
        ExternalOAuthProviderConfig {
            id: "google".to_string(),
            kind: ExternalOAuthKind::Google,
            display_name: Some("Google".to_string()),
            client_id: "google-cid".to_string(),
            client_secret_ref: SecretRef::new(format!("file:{}", g_sec_file.display())),
            authorize_url: Some(format!("http://{idp_addr}/google/authorize")),
            token_url: Some(format!("http://{idp_addr}/google/token")),
            userinfo_url: Some(format!("http://{idp_addr}/google/userinfo")),
            scopes: vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ],
            proxy_url: None,
        },
        ExternalOAuthProviderConfig {
            id: "github".to_string(),
            kind: ExternalOAuthKind::Github,
            display_name: Some("GitHub".to_string()),
            client_id: "github-cid".to_string(),
            client_secret_ref: SecretRef::new(format!("file:{}", gh_sec_file.display())),
            authorize_url: Some(format!("http://{idp_addr}/github/authorize")),
            token_url: Some(format!("http://{idp_addr}/github/token")),
            userinfo_url: Some(format!("http://{idp_addr}/github/user")),
            scopes: vec!["read:user".to_string(), "user:email".to_string()],
            proxy_url: None,
        },
    ];

    let (bound_addr, _state, shutdown_tx) = spawn_test_server(cfg, None, None).await.unwrap();
    let base = format!("http://{bound_addr}");
    let no_redir_client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. `/api/auth/session` advertises both providers with relative start URLs.
    let sess0: serde_json::Value = no_redir_client
        .get(format!("{base}/api/auth/session"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        sess0["data"]["oauth_providers"].as_array().unwrap().len(),
        2
    );

    // 2. Google `/start` sets HttpOnly state cookie + 302 to IdP with PKCE S256 challenge.
    let g_start = no_redir_client
        .get(format!("{base}/api/auth/oauth/google/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(g_start.status(), StatusCode::FOUND);
    let g_state_cookie = extract_set_cookie_pair(&g_start, "cardo_oauth_state").unwrap();
    let g_loc = g_start
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let g_url = reqwest::Url::parse(g_loc).unwrap();
    let g_params: std::collections::HashMap<String, String> =
        g_url.query_pairs().into_owned().collect();
    let g_state = g_params.get("state").unwrap().clone();
    assert_eq!(
        g_params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    *expected_challenge.lock().unwrap() = Some(g_params.get("code_challenge").unwrap().clone());

    // CSRF test: wrong cookie -> 400 Bad Request
    let csrf_bad = no_redir_client
        .get(format!(
            "{base}/api/auth/oauth/google/callback?code=g-code-123&state={g_state}"
        ))
        .header(header::COOKIE, "cardo_oauth_state=forged_state")
        .send()
        .await
        .unwrap();
    assert_eq!(csrf_bad.status(), StatusCode::BAD_REQUEST);

    // Valid Google callback -> 302 to `/` + HttpOnly `cardo_session` cookie!
    let g_cb = no_redir_client
        .get(format!(
            "{base}/api/auth/oauth/google/callback?code=g-code-123&state={g_state}"
        ))
        .header(header::COOKIE, &g_state_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(g_cb.status(), StatusCode::FOUND);
    assert_eq!(
        g_cb.headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "/"
    );
    let g_session_cookie = extract_set_cookie_pair(&g_cb, "cardo_session").unwrap();

    let g_sess: serde_json::Value = no_redir_client
        .get(format!("{base}/api/auth/session"))
        .header(header::COOKIE, &g_session_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(g_sess["data"]["authenticated"], true);
    assert_eq!(g_sess["data"]["user"]["email"], "google-user@cardo.example");
    assert_eq!(
        g_sess["data"]["user"]["providers"],
        serde_json::json!(["google"])
    );
    assert_eq!(g_sess["data"]["active_workspace"]["is_personal"], true);

    // Replay attack: reusing the same state fails with 400 (single-use DB row consumed)!
    let replay_cb = no_redir_client
        .get(format!(
            "{base}/api/auth/oauth/google/callback?code=g-code-123&state={g_state}"
        ))
        .header(header::COOKIE, &g_state_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(replay_cb.status(), StatusCode::BAD_REQUEST);

    // 3. GitHub `/start` + callback verifies `/user/emails` primary verified email fallback!
    let gh_start = no_redir_client
        .get(format!("{base}/api/auth/oauth/github/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(gh_start.status(), StatusCode::FOUND);
    let gh_state_cookie = extract_set_cookie_pair(&gh_start, "cardo_oauth_state").unwrap();
    let gh_url = reqwest::Url::parse(
        gh_start
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let gh_state = gh_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();

    let gh_cb = no_redir_client
        .get(format!(
            "{base}/api/auth/oauth/github/callback?code=gh-code-456&state={gh_state}"
        ))
        .header(header::COOKIE, &gh_state_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(gh_cb.status(), StatusCode::FOUND);
    let gh_session_cookie = extract_set_cookie_pair(&gh_cb, "cardo_session").unwrap();

    let gh_sess: serde_json::Value = no_redir_client
        .get(format!("{base}/api/auth/session"))
        .header(header::COOKIE, &gh_session_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gh_sess["data"]["authenticated"], true);
    assert_eq!(gh_sess["data"]["user"]["username"], "octo-dev");
    assert_eq!(gh_sess["data"]["user"]["email"], "gh-primary@cardo.example");
    assert_eq!(
        gh_sess["data"]["user"]["providers"],
        serde_json::json!(["github"])
    );

    let _ = shutdown_tx.send(());
}

#[tokio::test]
async fn legacy_admin_bearer_and_cookie_backward_compatibility() {
    let tmp = tempfile::tempdir().unwrap();
    let admin_secret_file = tmp.path().join("admin.secret");
    write_file_0600(&admin_secret_file, b"legacy-admin-secret-token-v020").unwrap();

    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = tmp.path().join("legacy-admin-data");
    cfg.mesh.tailscale_enabled = false;
    cfg.identity.admin_bearer_token = Some(SecretRef::new(format!(
        "file:{}",
        admin_secret_file.display()
    )));

    let (bound_addr, _state, shutdown_tx) = spawn_test_server(cfg, None, None).await.unwrap();
    let base = format!("http://{bound_addr}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Unauthenticated: `/api/hub` -> 401, `/api/auth/session` -> 200 `{ authenticated: false, auth_required: true, setup_required: true }`
    assert_eq!(
        client
            .get(format!("{base}/api/hub"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let unauth_sess: serde_json::Value = client
        .get(format!("{base}/api/auth/session"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unauth_sess["data"]["authenticated"], false);
    assert_eq!(unauth_sess["data"]["auth_required"], true);
    assert_eq!(unauth_sess["data"]["setup_required"], true);
    assert_eq!(unauth_sess["data"]["legacy_admin_mode"], false);

    // Bearer header works with `legacy_admin_mode: true`
    let bearer_hub = client
        .get(format!("{base}/api/hub"))
        .header(
            header::AUTHORIZATION,
            "Bearer legacy-admin-secret-token-v020",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(bearer_hub.status(), StatusCode::OK);

    // Android WebView `Cookie: cardo_session=<admin_token>` works with `legacy_admin_mode: true`
    let cookie_hub = client
        .get(format!("{base}/api/hub"))
        .header(
            header::COOKIE,
            "cardo_session=legacy-admin-secret-token-v020",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(cookie_hub.status(), StatusCode::OK);

    let cookie_sess: serde_json::Value = client
        .get(format!("{base}/api/auth/session"))
        .header(
            header::COOKIE,
            "cardo_session=legacy-admin-secret-token-v020",
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cookie_sess["data"]["authenticated"], true);
    assert_eq!(cookie_sess["data"]["auth_required"], true);
    assert_eq!(cookie_sess["data"]["legacy_admin_mode"], true);

    let _ = shutdown_tx.send(());
}
