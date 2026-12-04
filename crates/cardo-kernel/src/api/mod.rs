//! Cardo Microkernel HTTP Router:
//! - `/healthz` (unauthenticated liveness)
//! - `/api/auth/*` & `/api/workspaces/*` (multi-tenant accounts, Google/GitHub/OIDC SSO, RBAC, invites, PATs, resources)
//! - `/api/*` (4-page workspace-isolated console contract + Control plan/apply/rollback + HMAC probe ingest)
//! - `/.well-known/*` & `/oauth/*` (OAuth 2.1 delegated to `IdentitySlot`)
//! - `/w/{workspace_slug}/{mcp/*,v1/*}` (lock-free multi-tenant Yang routes via `ArcSwap<TenantRouteTable>`)
//! - `/v1/*` (Logical Model Northbound routes — global or auto-resolved `cardo_pat_`)
//! - Dynamic `control_mcp.path` (`/cardo/mcp`) & Virtual MCP Data-Plane profiles (`ArcSwap` live reload + auto-resolved `cardo_pat_`)
//! - Fail-Closed 404 for unknown reserved API/MCP/OAuth/V1/W/Control/Well-Known paths
//! - Embedded Desktop UI (compile-time gzip-9 + SHA-256 ETag/304 + immutable cache)

mod admin;
mod auth;
mod control;
mod oauth;
mod probe;
mod workspaces;

pub use cardo_core::model::{HealthzResponse, ProbeHeartbeatAck, ProbeLogsAck};

use crate::http_util::extract_bearer_token;
use crate::proxy::{
    handle_mcp_proxy, handle_pat_auto_mcp_proxy, handle_tenant_mcp_proxy,
    handle_tenant_v1_model_proxy, handle_tenant_v1_models, handle_v1_model_proxy, handle_v1_models,
};
use crate::state::KernelState;
use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::header::HeaderValue;
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, patch, post};
use bytes::Bytes;
use cardo_core::config::{normalize_route_path_str, path_matches_prefix};
use cardo_core::model::{ApiEnvelope, ErrorClass};
use flate2::read::GzDecoder;
use std::io::Read;
use std::sync::Arc;

include!(concat!(env!("OUT_DIR"), "/embedded_ui.rs"));

/// Builds the complete Cardo Axum router backed by lock-free `ArcSwap<RuntimeState>`
/// and `ArcSwap<TenantRouteTable>`.
/// Request body size limits are enforced dynamically per-request from live
/// `rt.config.server.max_request_body_bytes` so hot-reloads take effect immediately.
pub fn build_router(state: Arc<KernelState>) -> Router {
    Router::new()
        // Liveness probe (unauthenticated)
        .route("/healthz", get(admin::healthz_handler))
        // Multi-Tenant Auth, Sessions & External SSO (Google / GitHub / OIDC)
        .route("/api/auth/session", get(auth::api_auth_session_handler))
        .route("/api/auth/register", post(auth::api_auth_register_handler))
        .route("/api/auth/login", post(auth::api_auth_login_handler))
        .route("/api/auth/logout", post(auth::api_auth_logout_handler))
        .route(
            "/api/auth/sessions",
            get(auth::api_auth_sessions_list_handler),
        )
        .route(
            "/api/auth/sessions/{id}",
            delete(auth::api_auth_sessions_delete_handler),
        )
        .route(
            "/api/auth/oauth/{provider}/start",
            get(auth::api_auth_oauth_start_handler),
        )
        .route(
            "/api/auth/oauth/{provider}/callback",
            get(auth::api_auth_oauth_callback_handler),
        )
        // Multi-Tenant Workspaces, RBAC Members, Invites, Scoped PATs & Resources
        .route(
            "/api/workspaces",
            get(workspaces::api_workspaces_list_handler)
                .post(workspaces::api_workspaces_create_handler),
        )
        .route(
            "/api/workspaces/switch",
            post(workspaces::api_workspaces_switch_body_handler),
        )
        .route(
            "/api/workspaces/join",
            post(workspaces::api_workspaces_join_handler),
        )
        .route(
            "/api/workspaces/{id}/switch",
            post(workspaces::api_workspaces_switch_path_handler),
        )
        .route(
            "/api/workspaces/{id}/members",
            get(workspaces::api_workspace_members_list_handler),
        )
        .route(
            "/api/workspaces/{id}/members/{user_id}",
            patch(workspaces::api_workspace_member_patch_handler)
                .delete(workspaces::api_workspace_member_delete_handler),
        )
        .route(
            "/api/workspaces/{id}/invites",
            get(workspaces::api_workspace_invites_list_handler)
                .post(workspaces::api_workspace_invites_create_handler),
        )
        .route(
            "/api/workspaces/{id}/tokens",
            get(workspaces::api_workspace_tokens_list_handler)
                .post(workspaces::api_workspace_tokens_create_handler),
        )
        .route(
            "/api/workspaces/{id}/tokens/{token_id}",
            delete(workspaces::api_workspace_tokens_delete_handler),
        )
        .route(
            "/api/workspaces/{id}/resources",
            get(workspaces::api_workspace_resources_get_handler)
                .put(workspaces::api_workspace_resources_put_handler),
        )
        // Management & 4-page Workspace-Isolated Console API
        .route("/api/hub", get(admin::api_hub_handler))
        .route("/api/network", get(admin::api_network_handler))
        .route("/api/ai-connect", get(admin::api_ai_connect_handler))
        .route("/api/logs", get(admin::api_logs_handler))
        .route("/api/diagnostics", get(admin::api_diagnostics_handler))
        .route(
            "/api/diagnostics/export",
            get(admin::api_diagnostics_handler),
        )
        .route("/api/modules", get(admin::api_modules_handler))
        .route("/api/outbound", get(admin::api_outbound_handler))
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
        // Workspace-scoped lock-free Yang Data-Plane routes (`/w/{workspace_slug}/...`)
        .route(
            "/w/{workspace_slug}/v1/models",
            get(
                |State(state): State<Arc<KernelState>>,
                 Path(workspace_slug): Path<String>,
                 req: Request| {
                    handle_tenant_v1_models(state, workspace_slug, req)
                },
            ),
        )
        .route(
            "/w/{workspace_slug}/v1/chat/completions",
            post(
                |State(state): State<Arc<KernelState>>,
                 Path(workspace_slug): Path<String>,
                 req: Request| {
                    handle_tenant_v1_model_proxy(state, workspace_slug, "chat/completions", req)
                },
            ),
        )
        .route(
            "/w/{workspace_slug}/v1/responses",
            post(
                |State(state): State<Arc<KernelState>>,
                 Path(workspace_slug): Path<String>,
                 req: Request| {
                    handle_tenant_v1_model_proxy(state, workspace_slug, "responses", req)
                },
            ),
        )
        .route(
            "/w/{workspace_slug}/mcp",
            any(
                |State(state): State<Arc<KernelState>>,
                 Path(workspace_slug): Path<String>,
                 req: Request| async move {
                    let rt = state.runtime.load_full();
                    handle_tenant_mcp_proxy(state, rt, workspace_slug, "/mcp".to_string(), req)
                        .await
                },
            ),
        )
        .route(
            "/w/{workspace_slug}/mcp/{*rest}",
            any(
                |State(state): State<Arc<KernelState>>,
                 Path((workspace_slug, rest)): Path<(String, String)>,
                 req: Request| async move {
                    let rt = state.runtime.load_full();
                    let inner = format!("/mcp/{}", rest.trim_start_matches('/'));
                    handle_tenant_mcp_proxy(state, rt, workspace_slug, inner, req).await
                },
            ),
        )
        .route("/w", any(fail_closed_not_found))
        // Logical Model Northbound routes (global or auto-resolved `cardo_pat_`)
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
    let is_dynamic_or_api = {
        let path = req.uri().path();
        is_reserved_non_ui_prefix(path) || path == "/healthz"
    };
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
    [
        "/api",
        "/mcp",
        "/oauth",
        "/v1",
        "/w",
        "/cardo",
        "/.well-known",
    ]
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
    let norm_path = normalize_route_path_str(req.uri().path());

    // 1. Dynamic Control MCP path (e.g. `/cardo/mcp`)
    if rt.config.control_mcp.enabled
        && norm_path == normalize_route_path_str(&rt.config.control_mcp.path)
    {
        return control::handle_control_mcp(state, rt, req).await;
    }

    // 2A. Auto-resolved workspace PAT (`cardo_pat_...`) on `/mcp/*` routes (lock-free!)
    if path_matches_prefix(norm_path, "/mcp")
        && extract_bearer_token(req.headers()).is_some_and(|t| t.starts_with("cardo_pat_"))
    {
        if let Some(resp) =
            handle_pat_auto_mcp_proxy(Arc::clone(&state), Arc::clone(&rt), req).await
        {
            return resp;
        }
        return fail_closed_not_found().await.into_response();
    }

    // 2B. Dynamic global Virtual MCP Data-Plane profiles (hot-reloaded via ArcSwap!)
    if let Some(profile) = rt.modules.ai_pipe().match_profile(norm_path) {
        return handle_mcp_proxy(state, rt, profile, req).await;
    }

    // 3. Fail-Closed 404 for ANY unknown reserved route prefix (never fall through to SPA HTML!)
    if is_reserved_non_ui_prefix(norm_path) {
        return fail_closed_not_found().await.into_response();
    }

    // 4. Embedded Desktop UI (pre-compressed gzip-9 + ETag/304 + immutable assets)
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return fail_closed_not_found().await.into_response();
    }
    serve_embedded_ui(req.uri(), req.headers())
}

fn client_accepts_gzip(headers: &HeaderMap) -> bool {
    for hv in headers.get_all(header::ACCEPT_ENCODING) {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        for item in raw.split(',') {
            let mut parts = item.split(';');
            let coding = parts.next().map(str::trim).unwrap_or("");
            if !coding.eq_ignore_ascii_case("gzip") {
                continue;
            }
            let mut disallowed = false;
            for param in parts {
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                    && let Ok(q) = v.trim().parse::<f32>()
                    && q <= 0.0
                {
                    disallowed = true;
                }
            }
            if !disallowed {
                return true;
            }
        }
    }
    false
}

fn strip_weak_etag(tag: &str) -> &str {
    let trimmed = tag.trim();
    trimmed
        .strip_prefix("W/")
        .or_else(|| trimmed.strip_prefix("w/"))
        .unwrap_or(trimmed)
}

fn if_none_match_matches(headers: &HeaderMap, current_etag: &str) -> bool {
    let current_norm = strip_weak_etag(current_etag);
    for hv in headers.get_all(header::IF_NONE_MATCH) {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        for candidate in raw.split(',') {
            let cand = candidate.trim();
            if cand == "*" || strip_weak_etag(cand) == current_norm {
                return true;
            }
        }
    }
    false
}

fn build_embedded_asset_response(asset: &'static EmbeddedAsset, headers: &HeaderMap) -> Response {
    let serve_gzip = asset.is_gzip && client_accepts_gzip(headers);
    let etag = if serve_gzip {
        asset.etag_gzip.unwrap_or(asset.etag_raw)
    } else {
        asset.etag_raw
    };
    let cache = if asset.immutable {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };

    if if_none_match_matches(headers, etag) {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::NOT_MODIFIED;
        let h = resp.headers_mut();
        h.insert(header::ETAG, HeaderValue::from_static(etag));
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
        if asset.is_gzip {
            h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        }
        if serve_gzip {
            h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        }
        return resp;
    }

    let body = if serve_gzip {
        // Zero-copy, zero-CPU serving directly from static embedded gzip-9 bytes
        Body::from(Bytes::from_static(asset.data))
    } else if asset.is_gzip {
        // Transparent fallback for clients without `Accept-Encoding: gzip`
        let mut decoder = GzDecoder::new(asset.data);
        let mut plain = Vec::with_capacity(asset.raw_len);
        if decoder.read_to_end(&mut plain).is_err() {
            return (StatusCode::INTERNAL_SERVER_ERROR, "asset decode error").into_response();
        }
        Body::from(plain)
    } else {
        Body::from(Bytes::from_static(asset.data))
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(asset.content_type),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    h.insert(header::ETAG, HeaderValue::from_static(etag));
    if asset.is_gzip {
        h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
    if serve_gzip {
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    resp
}

fn serve_embedded_ui(uri: &Uri, headers: &HeaderMap) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.contains("..") {
        return (StatusCode::BAD_REQUEST, "invalid path").into_response();
    }
    let candidate = if path.is_empty() { "index.html" } else { path };

    if let Some(asset) = find_embedded_asset(candidate) {
        return build_embedded_asset_response(asset, headers);
    }

    // SPA fallback ONLY for extensionless UI paths (e.g. /network, /ai-connect, /logs)
    if !candidate.contains('.')
        && let Some(index) = find_embedded_asset("index.html")
    {
        return build_embedded_asset_response(index, headers);
    }

    (StatusCode::NOT_FOUND, "asset not found").into_response()
}
