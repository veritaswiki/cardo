use crate::http_util::{
    PulseParams, api_err, emit_workspace_pulse, overloaded_503_response, read_body_bounded,
    scrub_text,
};
use crate::proxy::{
    BodyReadError, MAX_NON_STREAM_RESPONSE_BYTES, SseMode, SseStreamSpec, contains_ascii_ci,
    copy_safe_response_headers, read_non_stream_body_with_timeout, select_upstream_client,
    stream_sse_response,
};
use crate::state::{KernelState, RuntimeState};
use crate::tenant::OperatorTokenEntry;
use axum::body::Body;
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use cardo_core::model::{ErrorClass, Severity, StreamKind};
use cardo_core::module::{AuthPrincipal, ModelRouteDecision, ModelRouteRequest};
use std::sync::Arc;
use std::time::{Duration, Instant};

const TOKEN_LIMIT_FIELDS: &[&str] = &["max_tokens", "max_completion_tokens", "max_output_tokens"];

fn enforce_max_output_tokens(
    payload: &serde_json::Value,
    ceiling: Option<u32>,
) -> std::result::Result<(), String> {
    let Some(obj) = payload.as_object() else {
        return Err("request payload must be a JSON object".to_string());
    };
    for &field in TOKEN_LIMIT_FIELDS {
        let Some(raw) = obj.get(field) else {
            continue;
        };
        if raw.is_null() {
            continue;
        }
        let Some(requested) = raw.as_u64() else {
            return Err(format!(
                "invalid '{field}' value: must be a positive integer"
            ));
        };
        if requested == 0 {
            return Err(format!("invalid '{field}' value: must be greater than 0"));
        }
        if let Some(max_allowed) = ceiling
            && requested > u64::from(max_allowed)
        {
            return Err(format!(
                "requested '{field}' ({requested}) exceeds max_output_tokens ceiling ({max_allowed})"
            ));
        }
    }
    Ok(())
}

fn build_upstream_headers(
    auth_header: Option<(String, String)>,
) -> std::result::Result<HeaderMap, &'static str> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Some((k, v)) = auth_header {
        let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) else {
            return Err("upstream auth header is invalid");
        };
        headers.insert(hn, hv);
    }
    Ok(headers)
}

#[allow(clippy::too_many_arguments)]
fn emit_model_pulse(
    state: &KernelState,
    workspace_id: Option<String>,
    used_token_id: Option<String>,
    req_id: String,
    endpoint_id: Option<String>,
    severity: Severity,
    status: StatusCode,
    err_class: ErrorClass,
    ttft_ms: Option<u64>,
    started: Instant,
    bytes: Option<u64>,
    summary: &str,
) {
    emit_workspace_pulse(
        state,
        workspace_id,
        used_token_id,
        PulseParams {
            req_id: Some(req_id),
            source: "ai_pipe:models".to_string(),
            endpoint_id,
            kind: StreamKind::GatewayPulse,
            severity,
            status: Some(status.as_u16()),
            err_class,
            ttft_ms,
            total_ms: Some(started.elapsed().as_millis() as u64),
            bytes,
            summary,
        },
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_v1_model_proxy(
    state: Arc<KernelState>,
    rt: Arc<RuntimeState>,
    token: Option<OperatorTokenEntry>,
    principal: AuthPrincipal,
    subpath: &'static str,
    parts: http::request::Parts,
    body: Body,
) -> Response {
    let started = Instant::now();
    let req_id = uuid::Uuid::new_v4().simple().to_string();
    let workspace_id: Option<String> = None;
    let used_token_id = token.as_ref().map(|t| t.token_id.clone());

    let Some(stream_guard) = state.try_acquire_stream_guard(&rt) else {
        let summary = format!("POST /v1/{subpath} overloaded (max_inflight_streams reached)");
        emit_model_pulse(
            &state,
            workspace_id,
            used_token_id,
            req_id,
            None,
            Severity::Warn,
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorClass::RateLimited,
            None,
            started,
            None,
            &summary,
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

    let decision = rt.modules.ai_pipe().route_model(&route_req);

    match decision {
        ModelRouteDecision::Deny {
            err_class,
            http_status,
            reason,
        } => {
            let status = StatusCode::from_u16(http_status).unwrap_or(StatusCode::FORBIDDEN);
            let clean_reason = scrub_text(&rt, &reason);
            let summary = format!("POST /v1/{subpath} denied: {clean_reason}");
            emit_model_pulse(
                &state,
                workspace_id,
                used_token_id,
                req_id,
                Some(alias),
                Severity::Warn,
                status,
                err_class,
                None,
                started,
                None,
                &summary,
            );
            api_err(&rt, status, "model_route_denied", err_class, clean_reason)
        }
        ModelRouteDecision::Allow {
            upstream_id,
            upstream_url,
            upstream_model,
            max_output_tokens,
            auth_header,
            ..
        } => {
            if let Err(reason) = enforce_max_output_tokens(&payload, max_output_tokens) {
                let summary = format!("POST /v1/{subpath} denied: {reason}");
                emit_model_pulse(
                    &state,
                    workspace_id,
                    used_token_id,
                    req_id,
                    Some(alias),
                    Severity::Warn,
                    StatusCode::BAD_REQUEST,
                    ErrorClass::PolicyBlocked,
                    None,
                    started,
                    None,
                    &summary,
                );
                return api_err(
                    &rt,
                    StatusCode::BAD_REQUEST,
                    "invalid_max_output_tokens",
                    ErrorClass::PolicyBlocked,
                    reason,
                );
            }
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "model".to_string(),
                    serde_json::Value::String(upstream_model.clone()),
                );
            }
            let encoded_body = match serde_json::to_vec(&payload) {
                Ok(bytes) => bytes,
                Err(_) => {
                    return api_err(
                        &rt,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "payload_encode_failed",
                        ErrorClass::Internal,
                        "failed encoding upstream model request payload",
                    );
                }
            };
            let target_url = format!("{}/{}", upstream_url.trim_end_matches('/'), subpath);

            let headers = match build_upstream_headers(auth_header) {
                Ok(h) => h,
                Err(msg) => {
                    let summary = format!("POST /v1/{subpath} upstream auth header invalid");
                    emit_model_pulse(
                        &state,
                        workspace_id,
                        used_token_id,
                        req_id,
                        Some(upstream_id),
                        Severity::Critical,
                        StatusCode::SERVICE_UNAVAILABLE,
                        ErrorClass::ConfigInvalid,
                        None,
                        started,
                        None,
                        &summary,
                    );
                    return api_err(
                        &rt,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "invalid_upstream_auth_header",
                        ErrorClass::ConfigInvalid,
                        msg,
                    );
                }
            };

            let upstream_cfg = rt
                .config
                .ai_pipe
                .upstreams
                .iter()
                .find(|u| u.id == upstream_id);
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
                    emit_model_pulse(
                        &state,
                        workspace_id,
                        used_token_id,
                        req_id,
                        Some(upstream_id),
                        Severity::Critical,
                        StatusCode::BAD_GATEWAY,
                        ErrorClass::UpstreamError,
                        None,
                        started,
                        None,
                        &summary,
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
                    emit_model_pulse(
                        &state,
                        workspace_id,
                        used_token_id,
                        req_id,
                        Some(upstream_id),
                        Severity::Critical,
                        StatusCode::GATEWAY_TIMEOUT,
                        ErrorClass::UpstreamTimeout,
                        None,
                        started,
                        None,
                        &summary,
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
                    emit_model_pulse(
                        &state,
                        workspace_id,
                        used_token_id,
                        req_id,
                        Some(upstream_id),
                        Severity::Critical,
                        StatusCode::BAD_GATEWAY,
                        ErrorClass::UpstreamError,
                        Some(ttft_ms),
                        started,
                        None,
                        &summary,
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
                    emit_model_pulse(
                        &state,
                        workspace_id,
                        used_token_id,
                        req_id,
                        Some(upstream_id),
                        Severity::Critical,
                        StatusCode::GATEWAY_TIMEOUT,
                        ErrorClass::UpstreamTimeout,
                        Some(ttft_ms),
                        started,
                        None,
                        &summary,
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
            emit_model_pulse(
                &state,
                workspace_id,
                used_token_id,
                req_id,
                Some(upstream_id),
                if status.as_u16() >= 500 {
                    Severity::Critical
                } else if status.as_u16() >= 400 {
                    Severity::Warn
                } else {
                    Severity::Ok
                },
                status,
                if status.as_u16() >= 400 {
                    ErrorClass::UpstreamError
                } else {
                    ErrorClass::None
                },
                Some(ttft_ms),
                started,
                Some(total_bytes),
                &summary,
            );

            let mut response = Response::new(Body::from(bytes));
            *response.status_mut() = status;
            *response.headers_mut() = out_headers;
            response
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{build_upstream_headers, enforce_max_output_tokens};
    use serde_json::json;

    #[test]
    fn enforce_max_output_tokens_rejects_invalid_and_over_ceiling_values() {
        for field in ["max_tokens", "max_completion_tokens", "max_output_tokens"] {
            assert!(enforce_max_output_tokens(&json!({ field: 4096 }), Some(4096)).is_ok());
            assert!(enforce_max_output_tokens(&json!({ field: null }), Some(4096)).is_ok());
            assert!(enforce_max_output_tokens(&json!({ field: 4097 }), Some(4096)).is_err());
            assert!(enforce_max_output_tokens(&json!({ field: 0 }), Some(4096)).is_err());
            assert!(enforce_max_output_tokens(&json!({ field: -1 }), Some(4096)).is_err());
            assert!(enforce_max_output_tokens(&json!({ field: 12.5 }), Some(4096)).is_err());
            assert!(enforce_max_output_tokens(&json!({ field: "100" }), Some(4096)).is_err());
            assert!(enforce_max_output_tokens(&json!({ field: true }), Some(4096)).is_err());
            assert!(enforce_max_output_tokens(&json!({ field: 0 }), None).is_err());
            assert!(enforce_max_output_tokens(&json!({ field: -5 }), None).is_err());
        }
        assert!(enforce_max_output_tokens(&json!({ "model": "m1" }), Some(4096)).is_ok());
    }

    #[test]
    fn build_upstream_headers_fails_closed_on_invalid_auth_header() {
        assert!(build_upstream_headers(None).is_ok());
        assert!(
            build_upstream_headers(Some((
                "Authorization".to_string(),
                "Bearer valid-token".to_string()
            )))
            .is_ok()
        );
        assert!(
            build_upstream_headers(Some(("Bad Header".to_string(), "Bearer ok".to_string())))
                .is_err()
        );
        assert!(
            build_upstream_headers(Some((
                "Authorization".to_string(),
                "Bearer bad\r\nX-Injected: 1".to_string()
            )))
            .is_err()
        );
    }
}
