//! Health & 4-page Desktop UI read endpoints (`/healthz`, `/api/{hub,network,ai-connect,logs,diagnostics,diagnostics/export,modules,outbound,update/status}`)
//! with strict per-workspace tenant isolation.

use crate::http_util::{api_err, require_caller_auth, scrub_text};
use crate::state::KernelState;
use crate::updater::{build_update_status_view, evaluate_current_idle_gate};
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use cardo_core::CARDO_VERSION;
use cardo_core::model::{
    AiConnectSnapshot, ApiEnvelope, DiagnosticBundle, ErrorClass, HealthzResponse, HubSnapshot,
    LogQuery, LogsResponse, ModuleStatusView, NetworkSnapshot, Severity, StreamKind,
    UpdateStatusView,
};
use cardo_core::telemetry::read_self_rss_kib;
use cardo_core::update::current_platform;
use chrono::Utc;
use std::collections::HashMap;
use std::sync::Arc;
use tracing::warn;

/// Hard upper bound (in bytes) for log filter query parameters (`keyword`, `source`, `node_id`, `service`).
pub const MAX_LOG_FILTER_LEN: usize = 256;

pub(super) async fn healthz_handler(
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

pub(super) async fn api_hub_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let caller =
        match require_caller_auth(&state, &rt, &Method::GET, "/api/hub", &headers, None).await {
            Ok(c) => c,
            Err(resp) => return resp,
        };

    if !caller.is_default_workspace() {
        let update_view = state
            .update_status
            .read()
            .ok()
            .map(|u| u.clone())
            .unwrap_or_default();
        let table = state.tenant_routes.load();
        let hub = if let Some(tenant) = table.workspaces_by_id.get(&caller.workspace_id) {
            tenant.build_hub_snapshot(
                state.active_stream_count(),
                state.dropped_event_count(),
                rt.modules.status_views(),
                update_view,
            )
        } else {
            HubSnapshot {
                version: CARDO_VERSION.to_string(),
                generated_at: Utc::now(),
                overall: Severity::Ok,
                active_streams: state.active_stream_count(),
                dropped_events: state.dropped_event_count(),
                alerts: Vec::new(),
                groups: Vec::new(),
                modules: rt.modules.status_views(),
                update: update_view,
                workspace_id: Some(caller.workspace_id),
            }
        };
        return Json(ApiEnvelope::ok(hub)).into_response();
    }

    let cached = state.hub_snapshot.read().ok().and_then(|g| g.clone());
    let mut hub: HubSnapshot = match cached {
        Some(snap) => snap,
        None => state.collect_snapshots_once().await.0,
    };
    hub.active_streams = state.active_stream_count();
    hub.dropped_events = state.dropped_event_count();
    hub.modules = rt.modules.status_views();
    Json(ApiEnvelope::ok(hub)).into_response()
}

pub(super) async fn api_network_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let caller = match require_caller_auth(
        &state,
        &rt,
        &Method::GET,
        "/api/network",
        &headers,
        None,
    )
    .await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    if !caller.is_default_workspace() {
        let ws_id = caller.workspace_id.clone();
        let ws_for_db = ws_id.clone();
        let hbs = state
            .with_store(move |s| s.list_heartbeats(Some(&ws_for_db)))
            .await
            .unwrap_or_default();
        let table = state.tenant_routes.load();
        let net = if let Some(tenant) = table.workspaces_by_id.get(&ws_id) {
            tenant.build_network_snapshot(&hbs, rt.config.mesh.probe_stale_after_secs)
        } else {
            NetworkSnapshot {
                generated_at: Utc::now(),
                tailscale_online: false,
                tailscale_self_ip: None,
                nodes: Vec::new(),
                ingress_routes: Vec::new(),
                tailscale_exposures: Vec::new(),
                workspace_id: Some(ws_id),
            }
        };
        return Json(ApiEnvelope::ok(net)).into_response();
    }

    let cached = state.network_snapshot.read().ok().and_then(|g| g.clone());
    let net: NetworkSnapshot = match cached {
        Some(snap) => snap,
        None => state.collect_snapshots_once().await.1,
    };
    Json(ApiEnvelope::ok(net)).into_response()
}

pub(super) async fn api_ai_connect_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let caller =
        match require_caller_auth(&state, &rt, &Method::GET, "/api/ai-connect", &headers, None)
            .await
        {
            Ok(c) => c,
            Err(resp) => return resp,
        };

    if !caller.is_default_workspace() {
        let table = state.tenant_routes.load();
        let snap = if let Some(tenant) = table.workspaces_by_id.get(&caller.workspace_id) {
            tenant.build_ai_connect_snapshot()
        } else {
            AiConnectSnapshot {
                generated_at: Utc::now(),
                mcp_profiles: Vec::new(),
                model_contracts: Vec::new(),
                client_snippets: Vec::new(),
                recent_plans: Vec::new(),
                control_mcp_path: rt.config.control_mcp.path.clone(),
                can_rollback: false,
                workspace_id: Some(caller.workspace_id),
            }
        };
        return Json(ApiEnvelope::ok(snap)).into_response();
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

pub(super) async fn api_logs_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let rt = state.runtime.load();
    let caller = match require_caller_auth(
        &state,
        &rt,
        &Method::GET,
        "/api/logs",
        &headers,
        Some("logs:read"),
    )
    .await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };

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

    let source = non_empty_param(&params, "source");
    let node_id = non_empty_param(&params, "node_id");
    let service = non_empty_param(&params, "service");
    let keyword = non_empty_param(&params, "keyword");

    for (name, val) in [
        ("source", source.as_deref()),
        ("node_id", node_id.as_deref()),
        ("service", service.as_deref()),
        ("keyword", keyword.as_deref()),
    ] {
        if val.is_some_and(|s| s.len() > MAX_LOG_FILTER_LEN) {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "query_param_too_long",
                ErrorClass::PolicyBlocked,
                format!(
                    "query parameter '{name}' exceeds maximum length of {MAX_LOG_FILTER_LEN} bytes"
                ),
            );
        }
    }

    let query = LogQuery {
        source,
        node_id,
        service,
        kind: non_empty_param(&params, "kind").and_then(|s| s.parse::<StreamKind>().ok()),
        only_errors,
        keyword,
        since,
        limit,
        workspace_id: Some(caller.workspace_id),
    };

    match state.query_merged_logs(&query).await {
        Ok(resp) => Json(ApiEnvelope::<LogsResponse>::ok(resp)).into_response(),
        Err(err) => {
            warn!(
                error = %scrub_text(&rt, &err.to_string()),
                "failed to query merged logs"
            );
            api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "logs_query_failed",
                ErrorClass::Internal,
                "failed to query logs",
            )
        }
    }
}

pub(super) async fn api_diagnostics_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let caller = match require_caller_auth(
        &state,
        &rt,
        &Method::GET,
        "/api/diagnostics",
        &headers,
        Some("logs:read"),
    )
    .await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    match state
        .export_redacted_diagnostics_for_workspace(Some(&caller.workspace_id))
        .await
    {
        Ok(bundle) => Json(ApiEnvelope::<DiagnosticBundle>::ok(bundle)).into_response(),
        Err(err) => api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "diagnostics_failed",
            ErrorClass::Internal,
            err.to_string(),
        ),
    }
}

pub(super) async fn api_modules_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    if let Err(resp) =
        require_caller_auth(&state, &rt, &Method::GET, "/api/modules", &headers, None).await
    {
        return resp;
    }
    let views: Vec<ModuleStatusView> = rt.modules.status_views();
    Json(ApiEnvelope::ok(views)).into_response()
}

pub(super) async fn api_outbound_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    if let Err(resp) =
        require_caller_auth(&state, &rt, &Method::GET, "/api/outbound", &headers, None).await
    {
        return resp;
    }
    let out = &rt.config.outbound;
    let ext = out
        .external_proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| scrub_text(&rt, s));
    let ts = out
        .tailnet_socks_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| scrub_text(&rt, s));
    let mode = match (ext.is_some(), ts.is_some()) {
        (true, true) => "split_proxy_and_tsnet",
        (true, false) => "explicit_proxy_chain",
        (false, true) => "transparent_tun_with_tsnet",
        (false, false) => "transparent_tun_or_direct",
    };
    let payload = serde_json::json!({
        "platform": current_platform().unwrap_or("unknown"),
        "mode": mode,
        "external_proxy_url": ext,
        "tailnet_socks_url": ts,
        "tailnet_domains": out.tailnet_domains,
        "bypass_domains": out.bypass_domains,
    });
    Json(ApiEnvelope::ok(payload)).into_response()
}

pub(super) async fn api_update_status_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    if let Err(resp) = require_caller_auth(
        &state,
        &rt,
        &Method::GET,
        "/api/update/status",
        &headers,
        None,
    )
    .await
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
