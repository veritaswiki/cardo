//! Cardo Microkernel HTTP Router:
//! - `/healthz` (unauthenticated liveness)
//! - `/api/*` (4-page desktop console contract + Control plan/apply/rollback + HMAC probe ingest)
//! - `/.well-known/*` & `/oauth/*` (OAuth 2.1 delegated to `IdentitySlot`)
//! - `/v1/*` (Logical Model Northbound routes delegated to `AiPipeSlot`)
//! - Dynamic `control_mcp.path` (`/cardo/mcp`) & Virtual MCP Data-Plane profiles (`ArcSwap` live reload!)
//! - Fail-Closed 404 for unknown reserved API/MCP/OAuth/V1/Control/Well-Known paths
//! - Embedded Desktop UI (`rust-embed` from `$OUT_DIR/web-dist`)

mod admin;
mod control;
mod oauth;
mod probe;

pub use cardo_core::model::{HealthzResponse, ProbeHeartbeatAck, ProbeLogsAck};

use crate::proxy::{handle_mcp_proxy, handle_v1_model_proxy, handle_v1_models};
use crate::state::KernelState;
use axum::Json;
use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::HeaderValue;
use axum::http::{Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use cardo_core::config::{normalize_route_path, path_matches_prefix};
use cardo_core::model::{ApiEnvelope, ErrorClass};
use rust_embed::Embed;
use std::sync::Arc;

#[derive(Embed)]
#[folder = "$OUT_DIR/web-dist"]
struct WebAssets;

/// Builds the complete Cardo Axum router backed by lock-free `ArcSwap<RuntimeState>`.
/// Request body size limits are enforced dynamically per-request from live
/// `rt.config.server.max_request_body_bytes` so hot-reloads take effect immediately.
pub fn build_router(state: Arc<KernelState>) -> Router {
    Router::new()
        // Liveness probe (unauthenticated)
        .route("/healthz", get(admin::healthz_handler))
        // Management & 4-page Desktop UI API
        .route("/api/hub", get(admin::api_hub_handler))
        .route("/api/network", get(admin::api_network_handler))
        .route("/api/ai-connect", get(admin::api_ai_connect_handler))
        .route("/api/logs", get(admin::api_logs_handler))
        .route("/api/diagnostics", get(admin::api_diagnostics_handler))
        .route("/api/modules", get(admin::api_modules_handler))
        .route("/api/update/status", get(admin::api_update_status_handler))
        .route("/api/control/plan", post(control::api_control_plan_handler))
        .route(
            "/api/control/apply",
            post(control::api_control_apply_handler),
        )
        .route(
            "/api/control/rollback",
            post(control::api_control_rollback_handler),
        )
        // Edge Probe HMAC-SHA256 ingest
        .route(
            "/api/probe/heartbeat",
            post(probe::api_probe_heartbeat_handler),
        )
        .route("/api/probe/logs", post(probe::api_probe_logs_handler))
        // Fail-Closed unknown /api/*
        .route("/api", any(fail_closed_not_found))
        .route("/api/{*rest}", any(fail_closed_not_found))
        // OAuth 2.1 & RFC 8414/9728 metadata endpoints (delegated to IdentitySlot)
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth::oauth_delegate_handler),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*rest}",
            get(oauth::oauth_delegate_handler),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::oauth_delegate_handler),
        )
        .route(
            "/.well-known/oauth-authorization-server/{*rest}",
            get(oauth::oauth_delegate_handler),
        )
        .route("/.well-known", any(fail_closed_not_found))
        .route("/.well-known/{*rest}", any(fail_closed_not_found))
        .route("/oauth/register", post(oauth::oauth_delegate_handler))
        .route(
            "/oauth/authorize",
            get(oauth::oauth_delegate_handler).post(oauth::oauth_delegate_handler),
        )
        .route("/oauth/token", post(oauth::oauth_delegate_handler))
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

pub(super) async fn fail_closed_not_found() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(ApiEnvelope::<serde_json::Value>::err(
            "not_found",
            ErrorClass::None,
            "route not found",
        )),
    )
}

async fn dynamic_dispatch_or_ui(State(state): State<Arc<KernelState>>, req: Request) -> Response {
    let rt = state.runtime.load_full();
    let norm_path = normalize_route_path(req.uri().path());

    // 1. Dynamic Control MCP path (e.g. `/cardo/mcp`)
    if rt.config.control_mcp.enabled
        && norm_path == normalize_route_path(&rt.config.control_mcp.path)
    {
        return control::handle_control_mcp(state, rt, req).await;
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
