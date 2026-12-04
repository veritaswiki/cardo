//! Virtual MCP Streamable HTTP / SSE Data-Plane Proxy (global & multi-tenant workspaces).

use super::{
    BodyReadError, DROP_REQUEST_HEADERS, MAX_NON_STREAM_RESPONSE_BYTES, PatScopeKind, SseMode,
    SseStreamSpec, authenticate_tenant_pat, contains_ascii_ci, copy_safe_response_headers,
    read_non_stream_body_with_timeout, select_upstream_client, starts_with_ascii_ci,
    stream_sse_response,
};
use crate::http_util::{
    PulseParams, api_err, auth_error_response, build_resource_uri, emit_workspace_pulse,
    extract_bearer_token, headers_to_btreemap, overloaded_503_response, read_body_bounded,
    scrub_text,
};
use crate::state::{KernelState, RuntimeState, resolve_secret_value};
use crate::tenant::{TenantRuntime, TenantTokenEntry};
use axum::Json;
use axum::body::Body;
use axum::extract::Request;
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use cardo_core::config::{
    AiUpstreamConfig, McpProfileConfig, UpstreamAuthMode, build_upstream_auth_header,
    normalize_route_path,
};
use cardo_core::model::{ErrorClass, Severity, StreamKind};
use cardo_core::module::{AiPipeSlot, AuthRequest, McpInspectDecision};
use cardo_core::redact::redact_json_value;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Handles a dynamically matched global Virtual MCP Data-Plane request (Streamable HTTP + SSE).
pub async fn handle_mcp_proxy(
    state: Arc<KernelState>,
    rt: Arc<RuntimeState>,
    profile: McpProfileConfig,
    req: Request,
) -> Response {
    let norm_path = normalize_route_path(req.uri().path());
    handle_mcp_proxy_inner(state, rt, None, None, profile, norm_path, req).await
}

/// Checks if an unprefixed `/mcp/*` request presents a `cardo_pat_` token and, if so,
/// resolves its bound workspace lock-free from `ArcSwap<TenantRouteTable>` and handles it.
/// Returns `None` when no `cardo_pat_` bearer token is presented.
pub async fn handle_pat_auto_mcp_proxy(
    state: Arc<KernelState>,
    rt: Arc<RuntimeState>,
    req: Request,
) -> Option<Response> {
    let bearer = extract_bearer_token(req.headers())?;
    if !bearer.starts_with("cardo_pat_") {
        return None;
    }

    let norm_path = normalize_route_path(req.uri().path());
    let (tenant, token) = match authenticate_tenant_pat(
        &state,
        &rt,
        req.headers(),
        None,
        &norm_path,
        &norm_path,
        PatScopeKind::Mcp,
    ) {
        Ok(Some(pair)) => pair,
        Ok(None) => return None,
        Err(resp) => return Some(resp),
    };

    let Some(profile) = tenant.ai_pipe.match_profile(&norm_path) else {
        return Some(api_err(
            &rt,
            StatusCode::NOT_FOUND,
            "mcp_profile_not_found",
            ErrorClass::None,
            "workspace MCP profile not found",
        ));
    };

    Some(
        handle_mcp_proxy_inner(
            state,
            rt,
            Some(tenant),
            Some(token),
            profile,
            norm_path,
            req,
        )
        .await,
    )
}

/// Handles a workspace-scoped Virtual MCP request at `/w/{workspace_slug}/mcp/{*rest}`.
pub async fn handle_tenant_mcp_proxy(
    state: Arc<KernelState>,
    rt: Arc<RuntimeState>,
    workspace_slug: String,
    inner_path: String,
    req: Request,
) -> Response {
    let started = Instant::now();
    let full_path = normalize_route_path(req.uri().path());
    let norm_inner = normalize_route_path(&inner_path);

    let tenant = {
        let table = state.tenant_routes.load();
        table.workspaces_by_slug.get(workspace_slug.trim()).cloned()
    };
    let Some(tenant) = tenant else {
        return api_err(
            &rt,
            StatusCode::NOT_FOUND,
            "workspace_not_found",
            ErrorClass::None,
            "workspace not found",
        );
    };

    let Some(profile) = tenant.ai_pipe.match_profile(&norm_inner) else {
        return api_err(
            &rt,
            StatusCode::NOT_FOUND,
            "mcp_profile_not_found",
            ErrorClass::None,
            "workspace MCP profile not found",
        );
    };

    let token_opt = match authenticate_tenant_pat(
        &state,
        &rt,
        req.headers(),
        Some(&tenant.workspace_id),
        &norm_inner,
        &full_path,
        PatScopeKind::Mcp,
    ) {
        Ok(Some((_resolved_tenant, tok))) => Some(tok),
        Ok(None) => {
            if profile.auth_scheme.is_anonymous() {
                None
            } else {
                let summary = format!("{} {full_path} workspace PAT required", req.method());
                emit_workspace_pulse(
                    &state,
                    Some(tenant.workspace_id.clone()),
                    None,
                    PulseParams {
                        req_id: None,
                        source: format!("ai_pipe:{}", profile.id),
                        endpoint_id: Some(profile.upstream_id.clone()),
                        kind: StreamKind::GatewayPulse,
                        severity: Severity::Warn,
                        status: Some(StatusCode::UNAUTHORIZED.as_u16()),
                        err_class: ErrorClass::AuthDenied,
                        ttft_ms: None,
                        total_ms: Some(started.elapsed().as_millis() as u64),
                        bytes: None,
                        summary: &summary,
                    },
                );
                return api_err(
                    &rt,
                    StatusCode::UNAUTHORIZED,
                    "auth_denied",
                    ErrorClass::AuthDenied,
                    "workspace API token (cardo_pat_) required",
                );
            }
        }
        Err(resp) => {
            let status = resp.status().as_u16();
            let summary = format!("{} {full_path} workspace PAT denied", req.method());
            emit_workspace_pulse(
                &state,
                Some(tenant.workspace_id.clone()),
                None,
                PulseParams {
                    req_id: None,
                    source: format!("ai_pipe:{}", profile.id),
                    endpoint_id: Some(profile.upstream_id.clone()),
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Warn,
                    status: Some(status),
                    err_class: ErrorClass::AuthDenied,
                    ttft_ms: None,
                    total_ms: Some(started.elapsed().as_millis() as u64),
                    bytes: None,
                    summary: &summary,
                },
            );
            return resp;
        }
    };

    handle_mcp_proxy_inner(state, rt, Some(tenant), token_opt, profile, full_path, req).await
}

async fn handle_mcp_proxy_inner(
    state: Arc<KernelState>,
    rt: Arc<RuntimeState>,
    tenant: Option<Arc<TenantRuntime>>,
    token: Option<TenantTokenEntry>,
    profile: McpProfileConfig,
    norm_path: String,
    req: Request,
) -> Response {
    let started = Instant::now();
    let req_id = uuid::Uuid::new_v4().simple().to_string();
    let method = req.method().clone();
    let pulse_source = format!("ai_pipe:{}", profile.id);
    let workspace_id = tenant.as_ref().map(|t| t.workspace_id.clone());
    let used_token_id = token.as_ref().map(|t| t.token_id.clone());

    if !matches!(method, Method::POST | Method::GET | Method::DELETE) {
        let mut resp = api_err(
            &rt,
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            ErrorClass::PolicyBlocked,
            "only GET, POST, DELETE are permitted for MCP endpoints",
        );
        resp.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, POST, DELETE"));
        return resp;
    }

    let req_headers_map = headers_to_btreemap(req.headers());

    // 1. Global IdentitySlot authentication (only for global non-tenant profiles).
    if tenant.is_none() && !profile.auth_scheme.is_anonymous() {
        let auth_req = AuthRequest {
            method: method.as_str().to_string(),
            path: norm_path.clone(),
            authorization: req_headers_map.get("authorization").cloned(),
            headers: req_headers_map.clone(),
            required_scheme: Some(profile.auth_scheme),
            resource_uri: Some(build_resource_uri(&rt, req.headers(), &norm_path)),
        };
        if let Err(auth_err) = rt.modules.identity().authenticate(&auth_req).await {
            let summary = format!("{method} {norm_path} auth denied");
            emit_workspace_pulse(
                &state,
                workspace_id,
                used_token_id,
                PulseParams {
                    req_id: Some(req_id),
                    source: pulse_source,
                    endpoint_id: Some(profile.upstream_id.clone()),
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Warn,
                    status: Some(auth_err.http_status()),
                    err_class: ErrorClass::AuthDenied,
                    ttft_ms: None,
                    total_ms: Some(started.elapsed().as_millis() as u64),
                    bytes: None,
                    summary: &summary,
                },
            );
            return auth_error_response(&rt, &auth_err);
        }
    }

    // 2. Bounded Yang-plane inflight limiter + active_streams RAII tracking.
    let Some(stream_guard) = state.try_acquire_stream_guard(&rt) else {
        let summary = format!("{method} {norm_path} overloaded (max_inflight_streams reached)");
        emit_workspace_pulse(
            &state,
            workspace_id,
            used_token_id,
            PulseParams {
                req_id: Some(req_id),
                source: pulse_source,
                endpoint_id: Some(profile.upstream_id.clone()),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Warn,
                status: Some(StatusCode::SERVICE_UNAVAILABLE.as_u16()),
                err_class: ErrorClass::RateLimited,
                ttft_ms: None,
                total_ms: Some(started.elapsed().as_millis() as u64),
                bytes: None,
                summary: &summary,
            },
        );
        return overloaded_503_response(&rt);
    };

    // 3. Collect dynamically bounded request body.
    let (parts, body) = req.into_parts();
    let raw_body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => {
            let summary = format!("{method} {norm_path} request body exceeds limit");
            emit_workspace_pulse(
                &state,
                workspace_id,
                used_token_id,
                PulseParams {
                    req_id: Some(req_id),
                    source: pulse_source,
                    endpoint_id: Some(profile.upstream_id.clone()),
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Warn,
                    status: Some(StatusCode::PAYLOAD_TOO_LARGE.as_u16()),
                    err_class: ErrorClass::PolicyBlocked,
                    ttft_ms: None,
                    total_ms: Some(started.elapsed().as_millis() as u64),
                    bytes: None,
                    summary: &summary,
                },
            );
            return resp;
        }
    };

    let parsed_json: Option<serde_json::Value> = if !raw_body.is_empty() {
        serde_json::from_slice(&raw_body).ok()
    } else {
        None
    };

    // 4. Inspect request via tenant's or global AiPipeSlot (strip bad headers, inject headers, block disallowed tools).
    let decision = match &tenant {
        Some(t) => {
            t.ai_pipe
                .inspect_mcp_request(&profile.id, &req_headers_map, parsed_json.as_ref())
        }
        None => rt.modules.ai_pipe().inspect_mcp_request(
            &profile.id,
            &req_headers_map,
            parsed_json.as_ref(),
        ),
    };

    let (outbound_body, stripped_headers, injected_headers, tool_name) = match decision {
        McpInspectDecision::Block {
            err_class,
            http_status,
            mut jsonrpc_error,
            reason,
        } => {
            let clean_reason = scrub_text(&rt, &reason);
            let summary = format!("{method} {norm_path} blocked: {clean_reason}");
            emit_workspace_pulse(
                &state,
                workspace_id,
                used_token_id,
                PulseParams {
                    req_id: Some(req_id),
                    source: pulse_source,
                    endpoint_id: Some(profile.upstream_id.clone()),
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Warn,
                    status: Some(http_status),
                    err_class,
                    ttft_ms: None,
                    total_ms: Some(started.elapsed().as_millis() as u64),
                    bytes: None,
                    summary: &summary,
                },
            );
            rt.modules.vault_ref().redact_json(&mut jsonrpc_error);
            redact_json_value(&mut jsonrpc_error);
            let status = StatusCode::from_u16(http_status).unwrap_or(StatusCode::FORBIDDEN);
            return (status, Json(jsonrpc_error)).into_response();
        }
        McpInspectDecision::Allow {
            forwarded_body,
            stripped_headers,
            injected_headers,
            tool_name,
        } => {
            let bytes = match forwarded_body {
                Some(v) => match serde_json::to_vec(&v) {
                    Ok(buf) => Bytes::from(buf),
                    Err(_) => raw_body,
                },
                None => raw_body,
            };
            (bytes, stripped_headers, injected_headers, tool_name)
        }
    };

    // 5. Resolve configured upstream (tenant-isolated or global) & build HTTP request.
    let upstream_opt = match &tenant {
        Some(t) => t.upstreams_by_id.get(&profile.upstream_id).cloned(),
        None => rt
            .config
            .ai_pipe
            .upstreams
            .iter()
            .find(|u| u.id == profile.upstream_id)
            .cloned(),
    };
    let Some(upstream) = upstream_opt else {
        let summary = format!("unknown upstream_id '{}'", profile.upstream_id);
        emit_workspace_pulse(
            &state,
            workspace_id,
            used_token_id,
            PulseParams {
                req_id: Some(req_id),
                source: pulse_source,
                endpoint_id: Some(profile.upstream_id.clone()),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Critical,
                status: Some(StatusCode::BAD_GATEWAY.as_u16()),
                err_class: ErrorClass::UpstreamError,
                ttft_ms: None,
                total_ms: Some(started.elapsed().as_millis() as u64),
                bytes: None,
                summary: &summary,
            },
        );
        return api_err(
            &rt,
            StatusCode::BAD_GATEWAY,
            "upstream_not_configured",
            ErrorClass::UpstreamError,
            "upstream MCP server not configured",
        );
    };

    let upstream_headers = match build_upstream_headers(
        &rt,
        &parts.headers,
        &profile,
        &upstream,
        &stripped_headers,
        &injected_headers,
    ) {
        Ok(h) => h,
        Err(_) => {
            let summary = format!("upstream '{}' credentials unavailable", upstream.id);
            emit_workspace_pulse(
                &state,
                workspace_id,
                used_token_id,
                PulseParams {
                    req_id: Some(req_id),
                    source: pulse_source,
                    endpoint_id: Some(upstream.id.clone()),
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Critical,
                    status: Some(StatusCode::SERVICE_UNAVAILABLE.as_u16()),
                    err_class: ErrorClass::AuthDenied,
                    ttft_ms: None,
                    total_ms: Some(started.elapsed().as_millis() as u64),
                    bytes: None,
                    summary: &summary,
                },
            );
            return api_err(
                &rt,
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream_credentials_unavailable",
                ErrorClass::AuthDenied,
                "upstream credentials unavailable",
            );
        }
    };

    let target_url = build_upstream_url(&upstream.url, parts.uri.query());
    let (client, _outbound_lane) =
        select_upstream_client(&rt, &target_url, upstream.disable_keepalive);

    let req_method =
        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::POST);
    let mut upstream_req = client
        .request(req_method, &target_url)
        .headers(upstream_headers);
    if !outbound_body.is_empty() {
        upstream_req = upstream_req.body(outbound_body);
    }

    let connect_timeout = Duration::from_secs(upstream.timeout_secs.max(1));
    let upstream_resp = match tokio::time::timeout(connect_timeout, upstream_req.send()).await {
        Ok(Ok(resp)) => resp,
        Ok(Err(_)) => {
            let summary = format!("{method} {norm_path} upstream unreachable");
            emit_workspace_pulse(
                &state,
                workspace_id,
                used_token_id,
                PulseParams {
                    req_id: Some(req_id),
                    source: pulse_source,
                    endpoint_id: Some(upstream.id.clone()),
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Critical,
                    status: Some(StatusCode::BAD_GATEWAY.as_u16()),
                    err_class: ErrorClass::UpstreamError,
                    ttft_ms: None,
                    total_ms: Some(started.elapsed().as_millis() as u64),
                    bytes: None,
                    summary: &summary,
                },
            );
            return api_err(
                &rt,
                StatusCode::BAD_GATEWAY,
                "upstream_unavailable",
                ErrorClass::UpstreamError,
                "upstream MCP server unavailable",
            );
        }
        Err(_) => {
            let summary = format!("{method} {norm_path} upstream timed out");
            emit_workspace_pulse(
                &state,
                workspace_id,
                used_token_id,
                PulseParams {
                    req_id: Some(req_id),
                    source: pulse_source,
                    endpoint_id: Some(upstream.id.clone()),
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Critical,
                    status: Some(StatusCode::GATEWAY_TIMEOUT.as_u16()),
                    err_class: ErrorClass::UpstreamTimeout,
                    ttft_ms: None,
                    total_ms: Some(started.elapsed().as_millis() as u64),
                    bytes: None,
                    summary: &summary,
                },
            );
            return api_err(
                &rt,
                StatusCode::GATEWAY_TIMEOUT,
                "upstream_timeout",
                ErrorClass::UpstreamTimeout,
                "upstream MCP server timed out",
            );
        }
    };

    let ttft_ms = started.elapsed().as_millis() as u64;
    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = upstream_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let is_sse = contains_ascii_ci(content_type, "text/event-stream");
    let is_json = !is_sse && contains_ascii_ci(content_type, "application/json");
    let is_text = !is_sse && !is_json && starts_with_ascii_ci(content_type, "text/");
    let out_headers = copy_safe_response_headers(upstream_resp.headers());
    let tool_suffix = tool_name
        .as_deref()
        .map(|t| format!(" tool={t}"))
        .unwrap_or_default();

    // 6A. Stream SSE responses while rewriting JSON-RPC `data:` frames and holding ActiveStreamGuard!
    if is_sse {
        return stream_sse_response(SseStreamSpec {
            state,
            stream_guard,
            upstream_resp,
            status,
            out_headers,
            req_id,
            source: pulse_source,
            endpoint_id: Some(upstream.id),
            workspace_id,
            used_token_id,
            summary_prefix: format!("{method} {norm_path} [sse]{tool_suffix}"),
            started,
            ttft_ms,
            mode: SseMode::McpRewrite {
                rt,
                tenant,
                profile_id: profile.id,
            },
            force_sse_headers: true,
        });
    }

    // 6B. Non-streaming response (`application/json` or plain text) with bounded body read timeout.
    let raw_resp_bytes = match read_non_stream_body_with_timeout(
        upstream_resp,
        connect_timeout,
        MAX_NON_STREAM_RESPONSE_BYTES,
    )
    .await
    {
        Ok(b) => b,
        Err(BodyReadError::ReadFailed) => {
            drop(stream_guard);
            let summary = format!("{method} {norm_path} upstream body read error");
            emit_workspace_pulse(
                &state,
                workspace_id,
                used_token_id,
                PulseParams {
                    req_id: Some(req_id),
                    source: pulse_source,
                    endpoint_id: Some(upstream.id),
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Critical,
                    status: Some(StatusCode::BAD_GATEWAY.as_u16()),
                    err_class: ErrorClass::UpstreamError,
                    ttft_ms: Some(ttft_ms),
                    total_ms: Some(started.elapsed().as_millis() as u64),
                    bytes: None,
                    summary: &summary,
                },
            );
            return api_err(
                &rt,
                StatusCode::BAD_GATEWAY,
                "upstream_read_error",
                ErrorClass::UpstreamError,
                "failed reading upstream response",
            );
        }
        Err(BodyReadError::Timeout) => {
            drop(stream_guard);
            let summary = format!("{method} {norm_path} upstream body read timed out");
            emit_workspace_pulse(
                &state,
                workspace_id,
                used_token_id,
                PulseParams {
                    req_id: Some(req_id),
                    source: pulse_source,
                    endpoint_id: Some(upstream.id),
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Critical,
                    status: Some(StatusCode::GATEWAY_TIMEOUT.as_u16()),
                    err_class: ErrorClass::UpstreamTimeout,
                    ttft_ms: Some(ttft_ms),
                    total_ms: Some(started.elapsed().as_millis() as u64),
                    bytes: None,
                    summary: &summary,
                },
            );
            return api_err(
                &rt,
                StatusCode::GATEWAY_TIMEOUT,
                "upstream_timeout",
                ErrorClass::UpstreamTimeout,
                "upstream response body timed out",
            );
        }
    };

    let (final_bytes, truncated) =
        if is_json && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw_resp_bytes) {
            let rewrite = match &tenant {
                Some(t) => t.ai_pipe.rewrite_mcp_response(&profile.id, val),
                None => rt.modules.ai_pipe().rewrite_mcp_response(&profile.id, val),
            };
            let encoded = serde_json::to_vec(&rewrite.body).unwrap_or(raw_resp_bytes);
            (encoded, rewrite.truncated)
        } else if is_text && let Ok(text) = std::str::from_utf8(&raw_resp_bytes) {
            let (clean, trunc) = match &tenant {
                Some(t) => t.ai_pipe.truncate_text_response(&profile.id, text),
                None => rt
                    .modules
                    .ai_pipe()
                    .truncate_text_response(&profile.id, text),
            };
            (clean.into_bytes(), trunc)
        } else {
            (raw_resp_bytes, false)
        };

    let total_bytes = final_bytes.len() as u64;
    let err_class = if truncated {
        ErrorClass::Truncated
    } else if status.as_u16() >= 400 {
        ErrorClass::UpstreamError
    } else {
        ErrorClass::None
    };

    drop(stream_guard);
    let summary = format!("{method} {norm_path}{tool_suffix} -> {}", status.as_u16());
    emit_workspace_pulse(
        &state,
        workspace_id,
        used_token_id,
        PulseParams {
            req_id: Some(req_id),
            source: pulse_source,
            endpoint_id: Some(upstream.id),
            kind: StreamKind::GatewayPulse,
            severity: if status.as_u16() >= 500 {
                Severity::Critical
            } else if status.as_u16() >= 400 || truncated {
                Severity::Warn
            } else {
                Severity::Ok
            },
            status: Some(status.as_u16()),
            err_class,
            ttft_ms: Some(ttft_ms),
            total_ms: Some(started.elapsed().as_millis() as u64),
            bytes: Some(total_bytes),
            summary: &summary,
        },
    );

    let mut response = Response::new(Body::from(final_bytes));
    *response.status_mut() = status;
    *response.headers_mut() = out_headers;
    response
}

fn build_upstream_headers(
    rt: &RuntimeState,
    incoming: &HeaderMap,
    profile: &McpProfileConfig,
    upstream: &AiUpstreamConfig,
    slot_stripped: &[String],
    slot_injected: &BTreeMap<String, String>,
) -> anyhow::Result<HeaderMap> {
    let mut out = HeaderMap::with_capacity(
        incoming
            .len()
            .saturating_add(profile.inject_headers.len())
            .saturating_add(slot_injected.len())
            .saturating_add(1),
    );
    for (name, val) in incoming {
        let name_str = name.as_str();
        if DROP_REQUEST_HEADERS.contains(&name_str)
            || profile
                .strip_headers
                .iter()
                .any(|h| h.trim().eq_ignore_ascii_case(name_str))
            || slot_stripped
                .iter()
                .any(|h| h.trim().eq_ignore_ascii_case(name_str))
        {
            continue;
        }
        out.append(name.clone(), val.clone());
    }

    match upstream.auth_mode {
        UpstreamAuthMode::None => {
            out.remove(header::AUTHORIZATION);
        }
        UpstreamAuthMode::Passthrough => {
            if let Some(auth_val) = incoming.get(header::AUTHORIZATION) {
                out.insert(header::AUTHORIZATION, auth_val.clone());
            }
        }
        UpstreamAuthMode::BearerInject | UpstreamAuthMode::HeaderInject => {
            let secret_ref = upstream
                .auth_secret_ref
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("missing auth_secret_ref"))?;
            let secret = resolve_secret_value(rt, secret_ref)?;
            if let Some((header_name, header_val)) = build_upstream_auth_header(
                upstream.auth_mode,
                upstream.auth_header.as_deref(),
                Some(&secret),
            ) {
                out.insert(
                    HeaderName::from_bytes(header_name.as_bytes())?,
                    HeaderValue::from_str(&header_val)?,
                );
            }
        }
    }

    for (k, v) in profile.inject_headers.iter().chain(slot_injected.iter()) {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            out.insert(hn, hv);
        }
    }

    Ok(out)
}

fn build_upstream_url(base: &str, query: Option<&str>) -> String {
    match query {
        Some(q) if !q.is_empty() => {
            if base.contains('?') {
                format!("{base}&{q}")
            } else {
                format!("{base}?{q}")
            }
        }
        _ => base.to_string(),
    }
}

pub(super) fn find_sse_frame_end(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len() {
        if i + 1 < buf.len() && buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, 2));
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some((i, 4));
        }
    }
    None
}

/// Rewrites JSON-RPC `data:` frames inside an SSE event block via global `AiPipeSlot::rewrite_mcp_response`.
pub fn rewrite_sse_frame(rt: &RuntimeState, profile_id: &str, raw_frame: &str) -> (String, bool) {
    rewrite_sse_frame_for_target(rt, None, profile_id, raw_frame)
}

pub(super) fn rewrite_sse_frame_for_target(
    rt: &RuntimeState,
    tenant: Option<&TenantRuntime>,
    profile_id: &str,
    raw_frame: &str,
) -> (String, bool) {
    let mut meta_lines: Vec<String> = Vec::new();
    let mut data_lines: Vec<String> = Vec::new();
    let normalized = raw_frame.replace("\r\n", "\n");

    for line in normalized.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest).to_string());
        } else if !line.is_empty() {
            meta_lines.push(line.to_string());
        }
    }

    if data_lines.is_empty() {
        return (raw_frame.to_string(), false);
    }

    let joined_data = data_lines.join("\n");
    let Ok(json_val) = serde_json::from_str::<serde_json::Value>(&joined_data) else {
        return (raw_frame.to_string(), false);
    };

    let rewrite = match tenant {
        Some(t) => t.ai_pipe.rewrite_mcp_response(profile_id, json_val),
        None => rt
            .modules
            .ai_pipe()
            .rewrite_mcp_response(profile_id, json_val),
    };
    let Ok(encoded) = serde_json::to_string(&rewrite.body) else {
        return (raw_frame.to_string(), rewrite.truncated);
    };

    let mut out = String::new();
    for m in meta_lines {
        out.push_str(&m);
        out.push('\n');
    }
    out.push_str("data: ");
    out.push_str(&encoded);
    out.push_str("\n\n");
    (out, rewrite.truncated)
}
