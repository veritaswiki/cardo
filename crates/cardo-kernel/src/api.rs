//! Cardo Microkernel HTTP Router:
//! - `/healthz` (unauthenticated liveness)
//! - `/api/*` (4-page desktop console contract + Control plan/apply/rollback + HMAC probe ingest)
//! - `/.well-known/*` & `/oauth/*` (OAuth 2.1 delegated to `IdentitySlot`)
//! - `/v1/*` (Logical Model Northbound routes delegated to `AiPipeSlot`)
//! - Dynamic `control_mcp.path` (`/cardo/mcp`) & Virtual MCP Data-Plane profiles (`ArcSwap` live reload!)
//! - Fail-Closed 404 for unknown reserved API/MCP/OAuth/V1/Control/Well-Known paths
//! - Embedded Desktop UI (`rust-embed` from `$OUT_DIR/web-dist`)

use crate::proxy::{
    auth_error_response, build_resource_uri, handle_mcp_proxy, handle_v1_model_proxy,
    handle_v1_models, headers_to_btreemap,
};
use crate::state::{KernelState, RollbackError, RuntimeState, resolve_secret_value};
use crate::updater::{build_update_status_view, evaluate_current_idle_gate};
use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use cardo_core::CARDO_VERSION;
use cardo_core::config::{normalize_route_path, path_matches_prefix};
use cardo_core::model::{
    AiConnectSnapshot, ApiEnvelope, DiagnosticBundle, ErrorClass, HubSnapshot, LogQuery,
    LogsResponse, ModuleStatusView, NetworkSnapshot, ProbeHeartbeat, ProbeLogBatch, Severity,
    StreamEvent, StreamKind, UpdateStatusView,
};
pub use cardo_core::model::{HealthzResponse, ProbeHeartbeatAck, ProbeLogsAck};
use cardo_core::module::{
    ApplyReceipt, AuthPrincipal, AuthRequest, AuthScheme, ControlMcpCall, PlanReceipt,
    RollbackReceipt,
};
use cardo_core::redact::{redact_json_value, redact_text};
use cardo_core::telemetry::read_self_rss_kib;
use chrono::{DateTime, Utc};
use rust_embed::Embed;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

#[derive(Embed)]
#[folder = "$OUT_DIR/web-dist"]
struct WebAssets;

#[derive(Debug, Deserialize)]
struct PlanRequest {
    yaml: String,
}

#[derive(Debug, Deserialize)]
struct ApplyRequest {
    plan_id: String,
}

/// Builds the complete Cardo Axum router backed by lock-free `ArcSwap<RuntimeState>`.
/// Request body size limits are enforced dynamically per-request from live
/// `rt.config.server.max_request_body_bytes` so hot-reloads take effect immediately.
pub fn build_router(state: Arc<KernelState>) -> Router {
    Router::new()
        // Liveness probe (unauthenticated)
        .route("/healthz", get(healthz_handler))
        // Management & 4-page Desktop UI API
        .route("/api/hub", get(api_hub_handler))
        .route("/api/network", get(api_network_handler))
        .route("/api/ai-connect", get(api_ai_connect_handler))
        .route("/api/logs", get(api_logs_handler))
        .route("/api/diagnostics", get(api_diagnostics_handler))
        .route("/api/modules", get(api_modules_handler))
        .route("/api/update/status", get(api_update_status_handler))
        .route("/api/control/plan", post(api_control_plan_handler))
        .route("/api/control/apply", post(api_control_apply_handler))
        .route("/api/control/rollback", post(api_control_rollback_handler))
        // Edge Probe HMAC-SHA256 ingest
        .route("/api/probe/heartbeat", post(api_probe_heartbeat_handler))
        .route("/api/probe/logs", post(api_probe_logs_handler))
        // Fail-Closed unknown /api/*
        .route("/api", any(fail_closed_not_found))
        .route("/api/{*rest}", any(fail_closed_not_found))
        // OAuth 2.1 & RFC 8414/9728 metadata endpoints (delegated to IdentitySlot)
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth_delegate_handler),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*rest}",
            get(oauth_delegate_handler),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth_delegate_handler),
        )
        .route(
            "/.well-known/oauth-authorization-server/{*rest}",
            get(oauth_delegate_handler),
        )
        .route("/.well-known", any(fail_closed_not_found))
        .route("/.well-known/{*rest}", any(fail_closed_not_found))
        .route("/oauth/register", post(oauth_delegate_handler))
        .route(
            "/oauth/authorize",
            get(oauth_delegate_handler).post(oauth_delegate_handler),
        )
        .route("/oauth/token", post(oauth_delegate_handler))
        .route("/oauth", any(fail_closed_not_found))
        .route("/oauth/{*rest}", any(fail_closed_not_found))
        // Logical Model Northbound routes
        .route(
            "/v1/models",
            get(|State(state): State<Arc<KernelState>>, req: Request| handle_v1_models(state, req)),
        )
        .route(
            "/v1/chat/completions",
            post(|State(state): State<Arc<KernelState>>, req: Request| {
                handle_v1_model_proxy(state, "chat/completions", req)
            }),
        )
        .route(
            "/v1/responses",
            post(|State(state): State<Arc<KernelState>>, req: Request| {
                handle_v1_model_proxy(state, "responses", req)
            }),
        )
        .route("/v1", any(fail_closed_not_found))
        .route("/v1/{*rest}", any(fail_closed_not_found))
        // Dynamic dispatch (control_mcp.path + hot-reloaded Virtual MCP profiles + embedded UI)
        .fallback(dynamic_dispatch_or_ui)
        .layer(DefaultBodyLimit::disable())
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

async fn read_bounded_body(
    headers: &HeaderMap,
    body: Body,
    max_body: usize,
) -> std::result::Result<axum::body::Bytes, Response> {
    if let Some(len) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && len > max_body
    {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(ApiEnvelope::<serde_json::Value>::err(
                "payload_too_large",
                ErrorClass::PolicyBlocked,
                "request body exceeds max_request_body_bytes",
            )),
        )
            .into_response());
    }
    axum::body::to_bytes(body, max_body).await.map_err(|_| {
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(ApiEnvelope::<serde_json::Value>::err(
                "payload_too_large",
                ErrorClass::PolicyBlocked,
                "request body exceeds max_request_body_bytes",
            )),
        )
            .into_response()
    })
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let is_dynamic_or_api = is_reserved_non_ui_prefix(&path) || path == "/healthz";
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if is_dynamic_or_api && !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

fn is_reserved_non_ui_prefix(path: &str) -> bool {
    ["/api", "/mcp", "/oauth", "/v1", "/cardo", "/.well-known"]
        .iter()
        .any(|prefix| path_matches_prefix(path, prefix))
}

async fn fail_closed_not_found() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(ApiEnvelope::<serde_json::Value>::err(
            "not_found",
            ErrorClass::None,
            "route not found",
        )),
    )
}

// ---------------------------------------------------------------------------
// Admin Authentication Helper
// ---------------------------------------------------------------------------

fn has_admin_auth_configured(rt: &RuntimeState) -> bool {
    rt.config.identity.admin_bearer_token.is_some()
        || rt.config.identity.admin_session_secret.is_some()
}

async fn require_admin_auth(
    state: &KernelState,
    rt: &RuntimeState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> std::result::Result<AuthPrincipal, Response> {
    if !has_admin_auth_configured(rt) {
        return Ok(AuthPrincipal {
            subject: "local-admin".to_string(),
            scheme: AuthScheme::Anonymous,
            scopes: vec!["cardo:admin".to_string()],
            audience: None,
            client_id: None,
        });
    }
    let hdr_map = headers_to_btreemap(headers);
    let auth_req = AuthRequest {
        method: method.as_str().to_string(),
        path: path.to_string(),
        authorization: hdr_map.get("authorization").cloned(),
        headers: hdr_map,
        required_scheme: Some(rt.config.control_mcp.auth_scheme),
        resource_uri: Some(build_resource_uri(rt, headers, path)),
    };
    match rt.modules.identity().authenticate(&auth_req).await {
        Ok(p) => Ok(p),
        Err(err) => {
            state.emit_pulse(StreamEvent {
                ts: Utc::now(),
                req_id: uuid::Uuid::new_v4().simple().to_string(),
                source: "admin_api".to_string(),
                endpoint_id: None,
                kind: StreamKind::AuditEvent,
                severity: Severity::Warn,
                status: Some(err.http_status()),
                err_class: ErrorClass::AuthDenied,
                ttft_ms: None,
                total_ms: None,
                bytes: None,
                redacted_summary: format!("{method} {path} admin auth denied"),
            });
            Err(auth_error_response(&err))
        }
    }
}

// ---------------------------------------------------------------------------
// Health & Management API Endpoints
// ---------------------------------------------------------------------------

async fn healthz_handler(
    State(state): State<Arc<KernelState>>,
) -> Json<ApiEnvelope<HealthzResponse>> {
    let rt = state.runtime.load();
    let views = rt.modules.status_views();
    let modules_healthy = views.len() == 8 && views.iter().all(|m| m.health.is_healthy());
    let active_streams = state.active_stream_count();
    let dropped_events = state.dropped_event_count();
    let (idle_gate_ready, _) = evaluate_current_idle_gate(
        &rt.config.update,
        active_streams,
        state.idle_for_secs(),
        state.is_config_tx_active(),
    );

    let payload = HealthzResponse {
        status: if modules_healthy {
            "ok".to_string()
        } else {
            "degraded".to_string()
        },
        version: CARDO_VERSION.to_string(),
        active_streams,
        dropped_events,
        rss_kib: read_self_rss_kib(),
        modules_healthy,
        idle_gate_ready,
    };
    Json(ApiEnvelope::ok(payload))
}

async fn api_hub_handler(State(state): State<Arc<KernelState>>, headers: HeaderMap) -> Response {
    let rt = state.runtime.load();
    if let Err(resp) = require_admin_auth(&state, &rt, &Method::GET, "/api/hub", &headers).await {
        return resp;
    }

    let cached = state.hub_snapshot.read().ok().and_then(|g| g.clone());
    let mut hub: HubSnapshot = match cached {
        Some(snap) => snap,
        None => state.collect_snapshots_once().await.0,
    };
    // Always reflect freshest atomic Yang counters.
    hub.active_streams = state.active_stream_count();
    hub.dropped_events = state.dropped_event_count();
    hub.modules = rt.modules.status_views();
    Json(ApiEnvelope::ok(hub)).into_response()
}

async fn api_network_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    if let Err(resp) = require_admin_auth(&state, &rt, &Method::GET, "/api/network", &headers).await
    {
        return resp;
    }

    let cached = state.network_snapshot.read().ok().and_then(|g| g.clone());
    let net: NetworkSnapshot = match cached {
        Some(snap) => snap,
        None => state.collect_snapshots_once().await.1,
    };
    Json(ApiEnvelope::ok(net)).into_response()
}

async fn api_ai_connect_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    if let Err(resp) =
        require_admin_auth(&state, &rt, &Method::GET, "/api/ai-connect", &headers).await
    {
        return resp;
    }

    let recent_plans = rt.modules.control_mcp().recent_plans();
    let can_rollback = state.can_rollback();
    let snap: AiConnectSnapshot = rt
        .modules
        .ai_pipe()
        .ai_connect_snapshot(recent_plans, can_rollback);
    Json(ApiEnvelope::ok(snap)).into_response()
}

fn non_empty_param(params: &HashMap<String, String>, key: &str) -> Option<String> {
    params
        .get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

async fn api_logs_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let rt = state.runtime.load();
    if let Err(resp) = require_admin_auth(&state, &rt, &Method::GET, "/api/logs", &headers).await {
        return resp;
    }

    let only_errors = params
        .get("only_errors")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let limit = params
        .get("limit")
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(200);
    let since = non_empty_param(&params, "since")
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
        .map(|dt| dt.with_timezone(&Utc));

    let query = LogQuery {
        source: non_empty_param(&params, "source"),
        node_id: non_empty_param(&params, "node_id"),
        service: non_empty_param(&params, "service"),
        kind: non_empty_param(&params, "kind").and_then(|s| s.parse::<StreamKind>().ok()),
        only_errors,
        keyword: non_empty_param(&params, "keyword"),
        since,
        limit,
    };

    match state.query_merged_logs(&query).await {
        Ok(resp) => Json(ApiEnvelope::<LogsResponse>::ok(resp)).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiEnvelope::<LogsResponse>::err(
                "logs_query_failed",
                ErrorClass::Internal,
                redact_text(&err.to_string()),
            )),
        )
            .into_response(),
    }
}

async fn api_diagnostics_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    if let Err(resp) =
        require_admin_auth(&state, &rt, &Method::GET, "/api/diagnostics", &headers).await
    {
        return resp;
    }

    match state.export_redacted_diagnostics().await {
        Ok(bundle) => Json(ApiEnvelope::<DiagnosticBundle>::ok(bundle)).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiEnvelope::<DiagnosticBundle>::err(
                "diagnostics_failed",
                ErrorClass::Internal,
                redact_text(&err.to_string()),
            )),
        )
            .into_response(),
    }
}

async fn api_modules_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    if let Err(resp) = require_admin_auth(&state, &rt, &Method::GET, "/api/modules", &headers).await
    {
        return resp;
    }
    let views: Vec<ModuleStatusView> = rt.modules.status_views();
    Json(ApiEnvelope::ok(views)).into_response()
}

async fn api_update_status_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    if let Err(resp) =
        require_admin_auth(&state, &rt, &Method::GET, "/api/update/status", &headers).await
    {
        return resp;
    }
    let cached = state.update_status.read().ok().map(|u| u.clone());
    let view: UpdateStatusView = build_update_status_view(
        &rt.config.update,
        state.active_stream_count(),
        state.idle_for_secs(),
        state.is_config_tx_active(),
        cached.as_ref().and_then(|u| u.latest_version.clone()),
        cached.as_ref().and_then(|u| u.last_checked_at),
    );
    Json(ApiEnvelope::ok(view)).into_response()
}

// ---------------------------------------------------------------------------
// Declarative Control Plane Endpoints: plan / apply / rollback
// ---------------------------------------------------------------------------

async fn api_control_plan_handler(State(state): State<Arc<KernelState>>, req: Request) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    if let Err(resp) = require_admin_auth(
        &state,
        &rt,
        &Method::POST,
        "/api/control/plan",
        &parts.headers,
    )
    .await
    {
        return resp;
    }

    let max_body = rt.config.server.max_request_body_bytes.max(1024);
    let raw_body = match read_bounded_body(&parts.headers, body, max_body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: PlanRequest = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiEnvelope::<PlanReceipt>::err(
                    "invalid_plan_request",
                    ErrorClass::ConfigInvalid,
                    "expected JSON body with 'yaml' field",
                )),
            )
                .into_response();
        }
    };

    match rt
        .modules
        .control_mcp()
        .plan_config(&rt.config, &req.yaml)
        .await
    {
        Ok(receipt) => Json(ApiEnvelope::<PlanReceipt>::ok(receipt)).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(ApiEnvelope::<PlanReceipt>::err(
                "plan_failed",
                ErrorClass::ConfigInvalid,
                redact_text(&err.to_string()),
            )),
        )
            .into_response(),
    }
}

async fn api_control_apply_handler(
    State(state): State<Arc<KernelState>>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    if let Err(resp) = require_admin_auth(
        &state,
        &rt,
        &Method::POST,
        "/api/control/apply",
        &parts.headers,
    )
    .await
    {
        return resp;
    }

    let max_body = rt.config.server.max_request_body_bytes.max(1024);
    let raw_body = match read_bounded_body(&parts.headers, body, max_body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: ApplyRequest = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiEnvelope::<ApplyReceipt>::err(
                    "invalid_apply_request",
                    ErrorClass::ConfigInvalid,
                    "expected JSON body with 'plan_id' field",
                )),
            )
                .into_response();
        }
    };

    let (mut receipt, new_cfg) = match rt
        .modules
        .control_mcp()
        .apply_plan(&req.plan_id, &rt.config)
        .await
    {
        Ok(pair) => pair,
        Err(err) => {
            let err_msg = redact_text(&err.to_string());
            let (status, err_class) = if !rt.config.control_mcp.allow_apply {
                (StatusCode::FORBIDDEN, ErrorClass::PolicyBlocked)
            } else {
                (StatusCode::BAD_REQUEST, ErrorClass::ConfigInvalid)
            };
            return (
                status,
                Json(ApiEnvelope::<ApplyReceipt>::err(
                    "apply_plan_rejected",
                    err_class,
                    err_msg,
                )),
            )
                .into_response();
        }
    };

    match state
        .apply_new_config(
            new_cfg,
            "apply_plan",
            Some(&req.plan_id),
            Some(&receipt.old_sha256),
            "applied declarative config plan via /api/control/apply",
        )
        .await
    {
        Ok((old_sha, new_sha, backup_path)) => {
            receipt.old_sha256 = old_sha;
            receipt.new_sha256 = new_sha;
            receipt.backup_path = backup_path;
            receipt.rolled_back_on_error = false;
            let _ = state.collect_snapshots_once().await;
            Json(ApiEnvelope::<ApplyReceipt>::ok(receipt)).into_response()
        }
        Err(err) => {
            state.emit_pulse(StreamEvent {
                ts: Utc::now(),
                req_id: uuid::Uuid::new_v4().simple().to_string(),
                source: "control_plane".to_string(),
                endpoint_id: Some(req.plan_id.clone()),
                kind: StreamKind::AuditEvent,
                severity: Severity::Critical,
                status: Some(StatusCode::UNPROCESSABLE_ENTITY.as_u16()),
                err_class: ErrorClass::ConfigInvalid,
                ttft_ms: None,
                total_ms: None,
                bytes: None,
                redacted_summary: format!(
                    "apply_plan {} failed self-check (auto-rolled back): {}",
                    req.plan_id,
                    redact_text(&err.to_string())
                ),
            });
            receipt.backup_path = None;
            receipt.rolled_back_on_error = true;
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(ApiEnvelope::<ApplyReceipt> {
                    ok: false,
                    ts: Utc::now(),
                    data: Some(receipt),
                    error: Some(cardo_core::model::ApiError {
                        code: "apply_self_check_failed_rolled_back".to_string(),
                        err_class: ErrorClass::ConfigInvalid,
                        message: redact_text(&err.to_string()),
                    }),
                    warnings: vec!["previous RuntimeState preserved (auto-rollback)".to_string()],
                }),
            )
                .into_response()
        }
    }
}

async fn api_control_rollback_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    if let Err(resp) = require_admin_auth(
        &state,
        &rt,
        &Method::POST,
        "/api/control/rollback",
        &headers,
    )
    .await
    {
        return resp;
    }

    match state.rollback_config("/api/control/rollback").await {
        Ok(receipt) => {
            let _ = state.collect_snapshots_once().await;
            Json(ApiEnvelope::<RollbackReceipt>::ok(receipt)).into_response()
        }
        Err(RollbackError::PolicyBlocked(msg)) => (
            StatusCode::FORBIDDEN,
            Json(ApiEnvelope::<RollbackReceipt>::err(
                "rollback_disabled",
                ErrorClass::PolicyBlocked,
                redact_text(&msg),
            )),
        )
            .into_response(),
        Err(RollbackError::Unavailable(msg)) => (
            StatusCode::CONFLICT,
            Json(ApiEnvelope::<RollbackReceipt>::err(
                "rollback_unavailable",
                ErrorClass::ConfigInvalid,
                redact_text(&msg),
            )),
        )
            .into_response(),
        Err(RollbackError::SelfCheckFailed(msg)) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(ApiEnvelope::<RollbackReceipt>::err(
                "rollback_self_check_failed",
                ErrorClass::ConfigInvalid,
                redact_text(&msg),
            )),
        )
            .into_response(),
        Err(RollbackError::Internal(msg)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiEnvelope::<RollbackReceipt>::err(
                "rollback_failed",
                ErrorClass::Internal,
                redact_text(&msg),
            )),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// Edge Probe HMAC-SHA256 Ingest Endpoints
// ---------------------------------------------------------------------------

fn verify_probe_hmac_request(
    state: &KernelState,
    rt: &RuntimeState,
    headers: &HeaderMap,
    raw_body: &[u8],
) -> std::result::Result<String, Response> {
    let Some(ref secret_ref) = rt.config.identity.probe_hmac_secret else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ApiEnvelope::<serde_json::Value>::err(
                "probe_auth_unconfigured",
                ErrorClass::AuthDenied,
                "probe HMAC secret is not configured",
            )),
        )
            .into_response());
    };

    let secret = match resolve_secret_value(rt, secret_ref) {
        Ok(s) => s,
        Err(_) => {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ApiEnvelope::<serde_json::Value>::err(
                    "probe_secret_unavailable",
                    ErrorClass::AuthDenied,
                    "probe HMAC secret reference unavailable",
                )),
            )
                .into_response());
        }
    };

    let node_id = headers
        .get("x-cardo-node")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ApiEnvelope::<serde_json::Value>::err(
                    "missing_probe_node",
                    ErrorClass::AuthDenied,
                    "missing or invalid X-Cardo-Node header",
                )),
            )
                .into_response()
        })?;

    let timestamp: i64 = headers
        .get("x-cardo-timestamp")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ApiEnvelope::<serde_json::Value>::err(
                    "missing_probe_timestamp",
                    ErrorClass::AuthDenied,
                    "missing or invalid X-Cardo-Timestamp header",
                )),
            )
                .into_response()
        })?;

    let signature = headers
        .get("x-cardo-signature")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ApiEnvelope::<serde_json::Value>::err(
                    "missing_probe_signature",
                    ErrorClass::AuthDenied,
                    "missing X-Cardo-Signature header",
                )),
            )
                .into_response()
        })?;

    // Optional per-request nonce header; falls back to node_id if caller only sends the 3 headers.
    let nonce = headers
        .get("x-cardo-nonce")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(node_id);

    let now_ts = Utc::now().timestamp();
    if let Err(err) = state.replay_guard.verify_and_record(
        secret.as_bytes(),
        timestamp,
        nonce,
        raw_body,
        signature,
        now_ts,
    ) {
        state.emit_pulse(StreamEvent {
            ts: Utc::now(),
            req_id: uuid::Uuid::new_v4().simple().to_string(),
            source: format!("probe:{node_id}"),
            endpoint_id: Some(format!("node:{node_id}")),
            kind: StreamKind::AuditEvent,
            severity: Severity::Warn,
            status: Some(StatusCode::UNAUTHORIZED.as_u16()),
            err_class: ErrorClass::AuthDenied,
            ttft_ms: None,
            total_ms: None,
            bytes: Some(raw_body.len() as u64),
            redacted_summary: format!(
                "probe HMAC rejected for '{node_id}': {}",
                redact_text(&err.to_string())
            ),
        });
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ApiEnvelope::<serde_json::Value>::err(
                "probe_hmac_invalid",
                ErrorClass::AuthDenied,
                redact_text(&err.to_string()),
            )),
        )
            .into_response());
    }

    Ok(node_id.to_string())
}

async fn api_probe_heartbeat_handler(
    State(state): State<Arc<KernelState>>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    let max_body = rt.config.server.max_request_body_bytes.max(1024);
    let body = match read_bounded_body(&parts.headers, body, max_body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    let header_node_id = match verify_probe_hmac_request(&state, &rt, &parts.headers, &body) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut hb: ProbeHeartbeat = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiEnvelope::<ProbeHeartbeatAck>::err(
                    "invalid_heartbeat_json",
                    ErrorClass::PolicyBlocked,
                    "invalid ProbeHeartbeat JSON payload",
                )),
            )
                .into_response();
        }
    };

    hb.node_id = hb.node_id.trim().to_string();
    if hb.node_id.is_empty() || hb.node_id != header_node_id {
        return (
            StatusCode::FORBIDDEN,
            Json(ApiEnvelope::<ProbeHeartbeatAck>::err(
                "probe_node_mismatch",
                ErrorClass::AuthDenied,
                "payload node_id does not match X-Cardo-Node header",
            )),
        )
            .into_response();
    }

    let hb_db = hb.clone();
    let received_at = match state.with_store(move |s| s.upsert_heartbeat(&hb_db)).await {
        Ok(ts) => ts,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiEnvelope::<ProbeHeartbeatAck>::err(
                    "heartbeat_persist_failed",
                    ErrorClass::Internal,
                    redact_text(&err.to_string()),
                )),
            )
                .into_response();
        }
    };

    let _ = rt
        .modules
        .mesh()
        .ingest_probe_heartbeat_at(hb.clone(), received_at);
    // Invalidate BOTH network and hub snapshot caches so alerts & node status refresh immediately.
    if let Ok(mut net_guard) = state.network_snapshot.write() {
        *net_guard = None;
    }
    if let Ok(mut hub_guard) = state.hub_snapshot.write() {
        *hub_guard = None;
    }

    Json(ApiEnvelope::ok(ProbeHeartbeatAck {
        accepted: true,
        node_id: hb.node_id,
    }))
    .into_response()
}

async fn api_probe_logs_handler(State(state): State<Arc<KernelState>>, req: Request) -> Response {
    let rt = state.runtime.load();
    if !rt.config.ledger.accept_probe_logs {
        return (
            StatusCode::FORBIDDEN,
            Json(ApiEnvelope::<ProbeLogsAck>::err(
                "probe_logs_disabled",
                ErrorClass::PolicyBlocked,
                "probe log ingestion is disabled in config",
            )),
        )
            .into_response();
    }

    let (parts, body) = req.into_parts();
    let max_body = rt.config.server.max_request_body_bytes.max(1024);
    let body = match read_bounded_body(&parts.headers, body, max_body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    let header_node_id = match verify_probe_hmac_request(&state, &rt, &parts.headers, &body) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut batch: ProbeLogBatch = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiEnvelope::<ProbeLogsAck>::err(
                    "invalid_probe_logs_json",
                    ErrorClass::PolicyBlocked,
                    "invalid ProbeLogBatch JSON payload",
                )),
            )
                .into_response();
        }
    };

    batch.node_id = batch.node_id.trim().to_string();
    if batch.node_id.is_empty() || batch.node_id != header_node_id {
        return (
            StatusCode::FORBIDDEN,
            Json(ApiEnvelope::<ProbeLogsAck>::err(
                "probe_node_mismatch",
                ErrorClass::AuthDenied,
                "payload node_id does not match X-Cardo-Node header",
            )),
        )
            .into_response();
    }

    // Mandatory hub-side redaction defense-in-depth before persistence in canonical SQLite store.
    for rec in &mut batch.records {
        rec.message = rt.modules.vault_ref().redact_text(&rec.message);
        rec.message = redact_text(&rec.message);
    }

    let node_id = batch.node_id.clone();
    let persisted = match state.with_store(move |s| s.insert_probe_logs(&batch)).await {
        Ok(n) => n,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiEnvelope::<ProbeLogsAck>::err(
                    "probe_logs_persist_failed",
                    ErrorClass::Internal,
                    redact_text(&err.to_string()),
                )),
            )
                .into_response();
        }
    };

    Json(ApiEnvelope::ok(ProbeLogsAck {
        ingested: persisted,
        node_id,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// OAuth 2.1 Delegation & Logical Model Routes
// ---------------------------------------------------------------------------

async fn oauth_delegate_handler(State(state): State<Arc<KernelState>>, req: Request) -> Response {
    let rt = state.runtime.load();
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(String::from);
    let headers_map = headers_to_btreemap(req.headers());

    let max_body = rt.config.server.max_request_body_bytes.max(1024);
    let body = match axum::body::to_bytes(req.into_body(), max_body).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(ApiEnvelope::<serde_json::Value>::err(
                    "payload_too_large",
                    ErrorClass::PolicyBlocked,
                    "OAuth request body exceeds limit",
                )),
            )
                .into_response();
        }
    };

    match rt
        .modules
        .identity()
        .handle_oauth_endpoint(&method, &path, query.as_deref(), &headers_map, &body)
        .await
    {
        Ok(Some(oauth_resp)) => {
            let status = StatusCode::from_u16(oauth_resp.status)
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let mut resp = Response::new(Body::from(oauth_resp.body));
            *resp.status_mut() = status;
            if let Ok(ct) = HeaderValue::from_str(&oauth_resp.content_type) {
                resp.headers_mut().insert(header::CONTENT_TYPE, ct);
            }
            for (k, v) in oauth_resp.headers {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    resp.headers_mut().insert(hn, hv);
                }
            }
            resp
        }
        Ok(None) => fail_closed_not_found().await.into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiEnvelope::<serde_json::Value>::err(
                "oauth_error",
                ErrorClass::Internal,
                redact_text(&err.to_string()),
            )),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// Control MCP Handler (`/cardo/mcp` or configured `control_mcp.path`)
// ---------------------------------------------------------------------------

async fn handle_control_mcp(
    state: Arc<KernelState>,
    rt: Arc<RuntimeState>,
    req: Request,
) -> Response {
    let started = Instant::now();
    let req_id = uuid::Uuid::new_v4().simple().to_string();
    let path = normalize_route_path(req.uri().path());

    if req.method() != Method::POST {
        let mut resp = (
            StatusCode::METHOD_NOT_ALLOWED,
            Json(ApiEnvelope::<serde_json::Value>::err(
                "method_not_allowed",
                ErrorClass::PolicyBlocked,
                "Control MCP requires POST JSON-RPC 2.0",
            )),
        )
            .into_response();
        resp.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return resp;
    }

    let principal = match require_admin_auth(&state, &rt, req.method(), &path, req.headers()).await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let _stream_guard = state.acquire_stream_guard();
    let max_body = rt.config.server.max_request_body_bytes.max(1024);
    let raw_body = match axum::body::to_bytes(req.into_body(), max_body).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32600, "message": "request body exceeds limit" }
                })),
            )
                .into_response();
        }
    };

    let rpc: serde_json::Value = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": "parse error: invalid JSON-RPC payload" }
                })),
            )
                .into_response();
        }
    };

    let jsonrpc_id = rpc.get("id").cloned();
    let method_name = rpc
        .get("method")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let params = rpc
        .get("params")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let (tool_name, arguments) = if method_name == "tools/call" {
        let tn = params
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(String::from);
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        (tn, args)
    } else {
        (None, params)
    };

    // Route `cardo_rollback` through the single canonical `KernelState::rollback_config`
    // path so `allow_apply=false`, 8-slot self-check, heartbeat re-hydration, and audit pulses
    // are enforced identically across `/cardo/mcp` and `/api/control/rollback`.
    if method_name == "tools/call" && tool_name.as_deref() == Some("cardo_rollback") {
        let (ok, err_class, mut payload) = match state.rollback_config("/cardo/mcp").await {
            Ok(receipt) => {
                let _ = state.collect_snapshots_once().await;
                let mut structured =
                    serde_json::to_value(&receipt).unwrap_or(serde_json::Value::Null);
                rt.modules.vault_ref().redact_json(&mut structured);
                let text =
                    serde_json::to_string_pretty(&structured).unwrap_or_else(|_| "{}".to_string());
                (
                    true,
                    ErrorClass::None,
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": jsonrpc_id.clone().unwrap_or(serde_json::Value::Null),
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": structured,
                            "isError": false,
                        }
                    }),
                )
            }
            Err(RollbackError::PolicyBlocked(msg)) => (
                false,
                ErrorClass::PolicyBlocked,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": jsonrpc_id.clone().unwrap_or(serde_json::Value::Null),
                    "error": {
                        "code": -32003,
                        "message": redact_text(&msg),
                        "data": { "err_class": ErrorClass::PolicyBlocked.as_str() }
                    }
                }),
            ),
            Err(RollbackError::Unavailable(msg) | RollbackError::SelfCheckFailed(msg)) => (
                false,
                ErrorClass::ConfigInvalid,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": jsonrpc_id.clone().unwrap_or(serde_json::Value::Null),
                    "error": {
                        "code": -32002,
                        "message": redact_text(&msg),
                        "data": { "err_class": ErrorClass::ConfigInvalid.as_str() }
                    }
                }),
            ),
            Err(RollbackError::Internal(msg)) => (
                false,
                ErrorClass::Internal,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": jsonrpc_id.clone().unwrap_or(serde_json::Value::Null),
                    "error": {
                        "code": -32603,
                        "message": redact_text(&msg),
                        "data": { "err_class": ErrorClass::Internal.as_str() }
                    }
                }),
            ),
        };
        redact_json_value(&mut payload);
        let encoded = serde_json::to_vec(&payload).unwrap_or_default();
        state.emit_pulse(StreamEvent {
            ts: Utc::now(),
            req_id,
            source: "control_mcp".to_string(),
            endpoint_id: Some("cardo_rollback".to_string()),
            kind: StreamKind::AuditEvent,
            severity: if ok { Severity::Ok } else { Severity::Warn },
            status: Some(StatusCode::OK.as_u16()),
            err_class,
            ttft_ms: None,
            total_ms: Some(started.elapsed().as_millis() as u64),
            bytes: Some(encoded.len() as u64),
            redacted_summary: format!(
                "POST {path} method={method_name} tool=cardo_rollback ok={ok}"
            ),
        });
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            encoded,
        )
            .into_response();
    }

    let call = ControlMcpCall {
        jsonrpc_id: jsonrpc_id.clone(),
        method: method_name.clone(),
        tool_name: tool_name.clone(),
        arguments: arguments.clone(),
        principal,
    };

    // Build tailored RuntimeContext: `cardo_logs_query` executes the real merged SQLite + Ledger
    // query with the caller's filters (up to 500 rows), while lightweight handshake methods skip log IO.
    let log_query_opt =
        if method_name == "tools/call" && tool_name.as_deref() == Some("cardo_logs_query") {
            Some(parse_control_mcp_log_query(&arguments))
        } else if matches!(
            method_name.as_str(),
            "initialize" | "ping" | "notifications/initialized" | "tools/list"
        ) {
            None
        } else {
            Some(LogQuery {
                limit: 100,
                ..LogQuery::default()
            })
        };

    let ctx = state.build_runtime_context_for_logs(log_query_opt).await;
    let mut result = match rt.modules.control_mcp().handle_call(&call, &ctx).await {
        Ok(res) => res,
        Err(err) => {
            state.emit_pulse(StreamEvent {
                ts: Utc::now(),
                req_id,
                source: "control_mcp".to_string(),
                endpoint_id: tool_name.clone(),
                kind: StreamKind::AuditEvent,
                severity: Severity::Critical,
                status: Some(StatusCode::INTERNAL_SERVER_ERROR.as_u16()),
                err_class: ErrorClass::Internal,
                ttft_ms: None,
                total_ms: Some(started.elapsed().as_millis() as u64),
                bytes: None,
                redacted_summary: format!("control_mcp error: {}", redact_text(&err.to_string())),
            });
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": jsonrpc_id,
                    "error": {
                        "code": -32603,
                        "message": redact_text(&err.to_string())
                    }
                })),
            )
                .into_response();
        }
    };

    // Whenever ControlMcpSlot mutates config, atomically rebuild + self-check + write single backup + swap ArcSwap!
    if let Some(new_cfg) = result.mutated_config.take() {
        let action = tool_name.as_deref().unwrap_or("control_mcp_mutate");
        let applied_plan_id = if action == "cardo_apply_plan" {
            arguments.get("plan_id").and_then(serde_json::Value::as_str)
        } else {
            None
        };
        match state
            .apply_new_config(
                new_cfg,
                action,
                applied_plan_id,
                Some(&rt.config_sha256),
                &format!("config mutation via Control MCP tool '{action}'"),
            )
            .await
        {
            Ok((old_sha, new_sha, backup_path)) => {
                // Populate real post-commit backup_path & hashes into MCP tool receipt payload.
                if let Some(structured) = result
                    .payload
                    .get_mut("result")
                    .and_then(|r| r.get_mut("structuredContent"))
                    .and_then(|s| s.as_object_mut())
                {
                    if let Some(bp) = backup_path {
                        structured.insert("backup_path".to_string(), serde_json::Value::String(bp));
                    }
                    structured.insert("old_sha256".to_string(), serde_json::Value::String(old_sha));
                    structured.insert("new_sha256".to_string(), serde_json::Value::String(new_sha));
                    if let Ok(pretty) = serde_json::to_string_pretty(&structured)
                        && let Some(text_node) =
                            result.payload.pointer_mut("/result/content/0/text")
                    {
                        *text_node = serde_json::Value::String(pretty);
                    }
                }
                let _ = state.collect_snapshots_once().await;
            }
            Err(err) => {
                state.emit_pulse(StreamEvent {
                    ts: Utc::now(),
                    req_id,
                    source: "control_mcp".to_string(),
                    endpoint_id: tool_name,
                    kind: StreamKind::AuditEvent,
                    severity: Severity::Critical,
                    status: Some(StatusCode::UNPROCESSABLE_ENTITY.as_u16()),
                    err_class: ErrorClass::ConfigInvalid,
                    ttft_ms: None,
                    total_ms: Some(started.elapsed().as_millis() as u64),
                    bytes: None,
                    redacted_summary: format!(
                        "control_mcp self-check failed (auto-rolled back): {}",
                        redact_text(&err.to_string())
                    ),
                });
                return (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": jsonrpc_id,
                        "error": {
                            "code": -32001,
                            "message": format!("config self-check failed; automatically rolled back: {}", redact_text(&err.to_string())),
                            "data": {
                                "err_class": ErrorClass::ConfigInvalid.as_str(),
                                "rolled_back_on_error": true
                            }
                        }
                    })),
                )
                    .into_response();
            }
        }
    }

    redact_json_value(&mut result.payload);
    let encoded = serde_json::to_vec(&result.payload).unwrap_or_default();

    state.emit_pulse(StreamEvent {
        ts: Utc::now(),
        req_id,
        source: "control_mcp".to_string(),
        endpoint_id: tool_name.clone(),
        kind: StreamKind::AuditEvent,
        severity: if result.ok {
            Severity::Ok
        } else {
            Severity::Warn
        },
        status: Some(StatusCode::OK.as_u16()),
        err_class: result.err_class,
        ttft_ms: None,
        total_ms: Some(started.elapsed().as_millis() as u64),
        bytes: Some(encoded.len() as u64),
        redacted_summary: format!(
            "POST {path} method={method_name} tool={} ok={}",
            tool_name.as_deref().unwrap_or("-"),
            result.ok
        ),
    });

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        encoded,
    )
        .into_response()
}

fn parse_control_mcp_log_query(args: &serde_json::Value) -> LogQuery {
    let limit = args
        .get("limit")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(100)
        .clamp(1, 500) as usize;
    LogQuery {
        source: args
            .get("source")
            .and_then(serde_json::Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        node_id: args
            .get("node_id")
            .and_then(serde_json::Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        service: args
            .get("service")
            .and_then(serde_json::Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        kind: args
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| s.trim().parse::<StreamKind>().ok()),
        only_errors: args
            .get("only_errors")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        keyword: args
            .get("keyword")
            .and_then(serde_json::Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        since: args
            .get("since")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc)),
        limit,
    }
}

// ---------------------------------------------------------------------------
// Dynamic Dispatch (Control MCP + Hot-Reloaded Virtual MCP Profiles) & UI Fallback
// ---------------------------------------------------------------------------

async fn dynamic_dispatch_or_ui(State(state): State<Arc<KernelState>>, req: Request) -> Response {
    let rt = state.runtime.load_full();
    let norm_path = normalize_route_path(req.uri().path());

    // 1. Dynamic Control MCP path (e.g. `/cardo/mcp`)
    if rt.config.control_mcp.enabled
        && norm_path == normalize_route_path(&rt.config.control_mcp.path)
    {
        return handle_control_mcp(state, rt, req).await;
    }

    // 2. Dynamic Virtual MCP Data-Plane profiles (hot-reloaded via ArcSwap!)
    if let Some(profile) = rt.modules.ai_pipe().match_profile(&norm_path) {
        return handle_mcp_proxy(state, rt, profile, req).await;
    }

    // 3. Fail-Closed 404 for ANY unknown reserved route prefix (never fall through to SPA HTML!)
    if is_reserved_non_ui_prefix(&norm_path) {
        return fail_closed_not_found().await.into_response();
    }

    // 4. Embedded Desktop UI (`rust-embed` from `$OUT_DIR/web-dist`)
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return fail_closed_not_found().await.into_response();
    }
    serve_embedded_ui(req.uri())
}

fn serve_embedded_ui(uri: &Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.contains("..") {
        return (StatusCode::BAD_REQUEST, "invalid path").into_response();
    }
    let candidate = if path.is_empty() { "index.html" } else { path };

    if let Some(file) = WebAssets::get(candidate) {
        let mime = mime_guess::from_path(candidate).first_or_octet_stream();
        let cache = if candidate.starts_with("assets/") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        return (
            [
                (header::CONTENT_TYPE, mime.as_ref()),
                (header::CACHE_CONTROL, cache),
            ],
            file.data,
        )
            .into_response();
    }

    // SPA fallback ONLY for extensionless UI paths (e.g. /network, /ai-connect, /logs)
    if !candidate.contains('.')
        && let Some(index) = WebAssets::get("index.html")
    {
        return (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            index.data,
        )
            .into_response();
    }

    (StatusCode::NOT_FOUND, "asset not found").into_response()
}
