//! Logical Model Northbound routes (`/v1/models`, `/v1/chat/completions`, `/v1/responses`)
//! for both global host config and workspace-scoped `/w/{workspace_slug}/v1/*` + auto-resolved `cardo_pat_`.

use super::{
    BodyReadError, MAX_NON_STREAM_RESPONSE_BYTES, PatScopeKind, SseMode, SseStreamSpec,
    authenticate_tenant_pat, contains_ascii_ci, copy_safe_response_headers,
    read_non_stream_body_with_timeout, select_upstream_client, stream_sse_response,
};
use crate::http_util::{
    PulseParams, api_err, auth_error_response, build_resource_uri, emit_workspace_pulse,
    headers_to_btreemap, overloaded_503_response, read_body_bounded, scrub_text,
};
use crate::state::{KernelState, RuntimeState};
use crate::tenant::{TenantRuntime, TenantTokenEntry};
use axum::Json;
use axum::body::Body;
use axum::extract::Request;
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use cardo_core::config::{ModelAliasConfig, normalize_route_path};
use cardo_core::model::{ErrorClass, Severity, StreamKind};
use cardo_core::module::{
    AiPipeSlot, AuthPrincipal, AuthRequest, AuthScheme, ModelRouteDecision, ModelRouteRequest,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn render_models_list(aliases: &[ModelAliasConfig]) -> Response {
    let data: Vec<serde_json::Value> = aliases
        .iter()
        .filter(|m| m.enabled)
        .map(|m| {
            serde_json::json!({
                "id": m.alias,
                "object": "model",
                "owned_by": "cardo",
                "context_window": m.context_window,
                "max_output_tokens": m.max_output_tokens,
                "allowed_efforts": m.allowed_efforts,
            })
        })
        .collect();

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "object": "list",
            "data": data,
        })),
    )
        .into_response()
}

/// Handles `GET /v1/models` returning enabled logical model contracts (or tenant models when `cardo_pat_` is presented).
pub async fn handle_v1_models(state: Arc<KernelState>, req: Request) -> Response {
    let rt = state.runtime.load_full();
    let (parts, _body) = req.into_parts();
    let norm_path = normalize_route_path(parts.uri.path());

    match authenticate_tenant_pat(
        &state,
        &rt,
        &parts.headers,
        None,
        &norm_path,
        &norm_path,
        PatScopeKind::Models,
    ) {
        Ok(Some((tenant, _tok))) => return render_models_list(&tenant.resources.model_contracts),
        Ok(None) => {}
        Err(resp) => return resp,
    }

    if let Err(resp) = authenticate_model_request(&state, &rt, &parts).await {
        return resp;
    }

    render_models_list(&rt.config.ai_pipe.model_aliases)
}

/// Handles `GET /w/{workspace_slug}/v1/models` strictly scoped to the requested workspace.
pub async fn handle_tenant_v1_models(
    state: Arc<KernelState>,
    workspace_slug: String,
    req: Request,
) -> Response {
    let rt = state.runtime.load_full();
    let (parts, _body) = req.into_parts();
    let full_path = normalize_route_path(parts.uri.path());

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

    match authenticate_tenant_pat(
        &state,
        &rt,
        &parts.headers,
        Some(&tenant.workspace_id),
        "/v1/models",
        &full_path,
        PatScopeKind::Models,
    ) {
        Ok(Some((resolved, _tok))) => render_models_list(&resolved.resources.model_contracts),
        Ok(None) => api_err(
            &rt,
            StatusCode::UNAUTHORIZED,
            "auth_denied",
            ErrorClass::AuthDenied,
            "workspace API token (cardo_pat_) required",
        ),
        Err(resp) => resp,
    }
}

/// Handles `POST /v1/chat/completions` and `POST /v1/responses` (global or auto-resolved `cardo_pat_` workspace).
pub async fn handle_v1_model_proxy(
    state: Arc<KernelState>,
    subpath: &'static str,
    req: Request,
) -> Response {
    let rt = state.runtime.load_full();
    let (parts, body) = req.into_parts();
    let norm_path = normalize_route_path(parts.uri.path());

    match authenticate_tenant_pat(
        &state,
        &rt,
        &parts.headers,
        None,
        &norm_path,
        &norm_path,
        PatScopeKind::Models,
    ) {
        Ok(Some((tenant, token))) => {
            let principal = AuthPrincipal {
                subject: format!("pat:{}", token.token_id),
                scheme: AuthScheme::StaticBearer,
                scopes: token.scopes.clone(),
                audience: Some(tenant.workspace_id.clone()),
                client_id: Some(token.token_id.clone()),
            };
            return execute_v1_model_proxy(
                state,
                rt,
                Some(tenant),
                Some(token),
                principal,
                subpath,
                parts,
                body,
            )
            .await;
        }
        Ok(None) => {}
        Err(resp) => return resp,
    }

    let principal = match authenticate_model_request(&state, &rt, &parts).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    execute_v1_model_proxy(state, rt, None, None, principal, subpath, parts, body).await
}

/// Handles `POST /w/{workspace_slug}/v1/{chat/completions,responses}` strictly scoped to the workspace.
pub async fn handle_tenant_v1_model_proxy(
    state: Arc<KernelState>,
    workspace_slug: String,
    subpath: &'static str,
    req: Request,
) -> Response {
    let rt = state.runtime.load_full();
    let (parts, body) = req.into_parts();
    let full_path = normalize_route_path(parts.uri.path());
    let inner_path = format!("/v1/{subpath}");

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

    let token = match authenticate_tenant_pat(
        &state,
        &rt,
        &parts.headers,
        Some(&tenant.workspace_id),
        &inner_path,
        &full_path,
        PatScopeKind::Models,
    ) {
        Ok(Some((_resolved, tok))) => tok,
        Ok(None) => {
            return api_err(
                &rt,
                StatusCode::UNAUTHORIZED,
                "auth_denied",
                ErrorClass::AuthDenied,
                "workspace API token (cardo_pat_) required",
            );
        }
        Err(resp) => return resp,
    };

    let principal = AuthPrincipal {
        subject: format!("pat:{}", token.token_id),
        scheme: AuthScheme::StaticBearer,
        scopes: token.scopes.clone(),
        audience: Some(tenant.workspace_id.clone()),
        client_id: Some(token.token_id.clone()),
    };
    execute_v1_model_proxy(
        state,
        rt,
        Some(tenant),
        Some(token),
        principal,
        subpath,
        parts,
        body,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_v1_model_proxy(
    state: Arc<KernelState>,
    rt: Arc<RuntimeState>,
    tenant: Option<Arc<TenantRuntime>>,
    token: Option<TenantTokenEntry>,
    principal: AuthPrincipal,
    subpath: &'static str,
    parts: http::request::Parts,
    body: Body,
) -> Response {
    let started = Instant::now();
    let req_id = uuid::Uuid::new_v4().simple().to_string();
    let workspace_id = tenant.as_ref().map(|t| t.workspace_id.clone());
    let used_token_id = token.as_ref().map(|t| t.token_id.clone());

    let Some(stream_guard) = state.try_acquire_stream_guard(&rt) else {
        let summary = format!("POST /v1/{subpath} overloaded (max_inflight_streams reached)");
        emit_workspace_pulse(
            &state,
            workspace_id,
            used_token_id,
            PulseParams {
                req_id: Some(req_id),
                source: "ai_pipe:models".to_string(),
                endpoint_id: None,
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
    let raw_body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    let mut payload: serde_json::Value = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_json",
                ErrorClass::PolicyBlocked,
                "expected JSON request body",
            );
        }
    };

    let alias = payload
        .get("model")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if alias.is_empty() {
        return api_err(
            &rt,
            StatusCode::BAD_REQUEST,
            "missing_model",
            ErrorClass::PolicyBlocked,
            "missing 'model' field",
        );
    }

    let effort = payload
        .get("reasoning_effort")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            payload
                .get("reasoning")
                .and_then(|r| r.get("effort"))
                .and_then(serde_json::Value::as_str)
        })
        .map(String::from);

    let route_req = ModelRouteRequest {
        alias: alias.clone(),
        effort,
        principal: principal.subject,
        estimated_cost_usd: None,
    };

    let decision = match &tenant {
        Some(t) => t.ai_pipe.route_model(&route_req),
        None => rt.modules.ai_pipe().route_model(&route_req),
    };

    match decision {
        ModelRouteDecision::Deny {
            err_class,
            http_status,
            reason,
        } => {
            let status = StatusCode::from_u16(http_status).unwrap_or(StatusCode::FORBIDDEN);
            let clean_reason = scrub_text(&rt, &reason);
            let summary = format!("POST /v1/{subpath} denied: {clean_reason}");
            emit_workspace_pulse(
                &state,
                workspace_id,
                used_token_id,
                PulseParams {
                    req_id: Some(req_id),
                    source: "ai_pipe:models".to_string(),
                    endpoint_id: Some(alias),
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Warn,
                    status: Some(status.as_u16()),
                    err_class,
                    ttft_ms: None,
                    total_ms: Some(started.elapsed().as_millis() as u64),
                    bytes: None,
                    summary: &summary,
                },
            );
            api_err(&rt, status, "model_route_denied", err_class, clean_reason)
        }
        ModelRouteDecision::Allow {
            upstream_id,
            upstream_url,
            upstream_model,
            auth_header,
            ..
        } => {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "model".to_string(),
                    serde_json::Value::String(upstream_model.clone()),
                );
            }
            let encoded_body = serde_json::to_vec(&payload).unwrap_or_else(|_| raw_body.to_vec());
            let target_url = format!("{}/{}", upstream_url.trim_end_matches('/'), subpath);

            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            if let Some((k, v)) = auth_header
                && let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                )
            {
                headers.insert(hn, hv);
            }

            let upstream_cfg = match &tenant {
                Some(t) => t.upstreams_by_id.get(&upstream_id),
                None => rt
                    .config
                    .ai_pipe
                    .upstreams
                    .iter()
                    .find(|u| u.id == upstream_id),
            };
            let disable_keepalive = upstream_cfg.is_none_or(|u| u.disable_keepalive);
            let upstream_timeout =
                Duration::from_secs(upstream_cfg.map(|u| u.timeout_secs.max(1)).unwrap_or(120));
            let (client, _outbound_lane) =
                select_upstream_client(&rt, &target_url, disable_keepalive);

            let upstream_resp = match tokio::time::timeout(
                upstream_timeout,
                client
                    .post(&target_url)
                    .headers(headers)
                    .body(encoded_body)
                    .send(),
            )
            .await
            {
                Ok(Ok(r)) => r,
                Ok(Err(_)) => {
                    let summary = format!("POST /v1/{subpath} model upstream unreachable");
                    emit_workspace_pulse(
                        &state,
                        workspace_id,
                        used_token_id,
                        PulseParams {
                            req_id: Some(req_id),
                            source: "ai_pipe:models".to_string(),
                            endpoint_id: Some(upstream_id),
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
                        "model upstream unavailable",
                    );
                }
                Err(_) => {
                    let summary = format!("POST /v1/{subpath} model upstream timed out");
                    emit_workspace_pulse(
                        &state,
                        workspace_id,
                        used_token_id,
                        PulseParams {
                            req_id: Some(req_id),
                            source: "ai_pipe:models".to_string(),
                            endpoint_id: Some(upstream_id),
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
                        "model upstream timed out",
                    );
                }
            };

            let ttft_ms = started.elapsed().as_millis() as u64;
            let status = StatusCode::from_u16(upstream_resp.status().as_u16())
                .unwrap_or(StatusCode::BAD_GATEWAY);
            let is_sse = upstream_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| contains_ascii_ci(ct, "text/event-stream"));
            let out_headers = copy_safe_response_headers(upstream_resp.headers());

            if is_sse {
                return stream_sse_response(SseStreamSpec {
                    state,
                    stream_guard,
                    upstream_resp,
                    status,
                    out_headers,
                    req_id,
                    source: "ai_pipe:models".to_string(),
                    endpoint_id: Some(upstream_id),
                    workspace_id,
                    used_token_id,
                    summary_prefix: format!("POST /v1/{subpath} alias={alias} -> {upstream_model}"),
                    started,
                    ttft_ms,
                    mode: SseMode::Passthrough,
                    force_sse_headers: false,
                });
            }

            let bytes = match read_non_stream_body_with_timeout(
                upstream_resp,
                upstream_timeout,
                MAX_NON_STREAM_RESPONSE_BYTES,
            )
            .await
            {
                Ok(b) => b,
                Err(BodyReadError::ReadFailed) => {
                    drop(stream_guard);
                    let summary =
                        format!("POST /v1/{subpath} alias={alias} upstream body read error");
                    emit_workspace_pulse(
                        &state,
                        workspace_id,
                        used_token_id,
                        PulseParams {
                            req_id: Some(req_id),
                            source: "ai_pipe:models".to_string(),
                            endpoint_id: Some(upstream_id),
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
                        "failed reading model upstream response",
                    );
                }
                Err(BodyReadError::Timeout) => {
                    drop(stream_guard);
                    let summary =
                        format!("POST /v1/{subpath} alias={alias} upstream body read timed out");
                    emit_workspace_pulse(
                        &state,
                        workspace_id,
                        used_token_id,
                        PulseParams {
                            req_id: Some(req_id),
                            source: "ai_pipe:models".to_string(),
                            endpoint_id: Some(upstream_id),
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
                        "model upstream response body timed out",
                    );
                }
            };

            let total_bytes = bytes.len() as u64;
            drop(stream_guard);
            let summary = format!(
                "POST /v1/{subpath} alias={alias} -> {upstream_model} ({})",
                status.as_u16()
            );
            emit_workspace_pulse(
                &state,
                workspace_id,
                used_token_id,
                PulseParams {
                    req_id: Some(req_id),
                    source: "ai_pipe:models".to_string(),
                    endpoint_id: Some(upstream_id),
                    kind: StreamKind::GatewayPulse,
                    severity: if status.as_u16() >= 500 {
                        Severity::Critical
                    } else if status.as_u16() >= 400 {
                        Severity::Warn
                    } else {
                        Severity::Ok
                    },
                    status: Some(status.as_u16()),
                    err_class: if status.as_u16() >= 400 {
                        ErrorClass::UpstreamError
                    } else {
                        ErrorClass::None
                    },
                    ttft_ms: Some(ttft_ms),
                    total_ms: Some(started.elapsed().as_millis() as u64),
                    bytes: Some(total_bytes),
                    summary: &summary,
                },
            );

            let mut response = Response::new(Body::from(bytes));
            *response.status_mut() = status;
            *response.headers_mut() = out_headers;
            response
        }
    }
}

async fn authenticate_model_request(
    state: &KernelState,
    rt: &RuntimeState,
    parts: &http::request::Parts,
) -> std::result::Result<AuthPrincipal, Response> {
    let any_auth_enabled = rt.config.identity.admin_bearer_token.is_some()
        || rt.config.identity.admin_session_secret.is_some()
        || !rt.config.identity.static_bearers.is_empty()
        || rt
            .config
            .identity
            .amp_jwt
            .as_ref()
            .is_some_and(|a| a.enabled)
        || rt
            .config
            .identity
            .oauth21
            .as_ref()
            .is_some_and(|o| o.enabled);

    if !any_auth_enabled {
        return Ok(AuthPrincipal {
            subject: "local-loopback".to_string(),
            scheme: AuthScheme::Anonymous,
            scopes: vec!["models:invoke".to_string()],
            audience: None,
            client_id: None,
        });
    }

    let hdrs = headers_to_btreemap(&parts.headers);
    let norm_path = normalize_route_path(parts.uri.path());
    let auth_req = AuthRequest {
        method: parts.method.as_str().to_string(),
        path: norm_path.clone(),
        authorization: hdrs.get("authorization").cloned(),
        headers: hdrs,
        required_scheme: None,
        resource_uri: Some(build_resource_uri(rt, &parts.headers, &norm_path)),
    };
    match rt.modules.identity().authenticate(&auth_req).await {
        Ok(p) => Ok(p),
        Err(err) => {
            let summary = format!("{} {norm_path} auth denied", parts.method);
            emit_workspace_pulse(
                state,
                None,
                None,
                PulseParams {
                    req_id: None,
                    source: "ai_pipe:models".to_string(),
                    endpoint_id: None,
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Warn,
                    status: Some(err.http_status()),
                    err_class: ErrorClass::AuthDenied,
                    ttft_ms: None,
                    total_ms: None,
                    bytes: None,
                    summary: &summary,
                },
            );
            Err(auth_error_response(rt, &err))
        }
    }
}
