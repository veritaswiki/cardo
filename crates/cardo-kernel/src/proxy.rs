//! Yang-plane lock-free data proxy for:
//! - Virtual MCP Streamable HTTP / SSE profiles (`AiPipeSlot` header stripping,
//!   tool-policy blocking, JSON + SSE `data:` frame rewriting, `Mcp-Session-Id`
//!   forwarding, non-keepalive loopback client, RAII `ActiveStreamGuard`)
//! - Logical Model Northbound routes (`/v1/models`, `/v1/chat/completions`, `/v1/responses`)
//!
//! Architectural invariant: ZERO SQLite calls and ZERO subprocess spawns on this path.
//! Pulses are emitted via bounded `try_send`; backpressure increments `dropped_events`.

use crate::state::{KernelState, RuntimeState, resolve_secret_value};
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
use cardo_core::model::{ApiEnvelope, ErrorClass, Severity, StreamEvent, StreamKind};
use cardo_core::module::{
    AuthError, AuthPrincipal, AuthRequest, AuthScheme, McpInspectDecision, ModelRouteDecision,
    ModelRouteRequest,
};
use cardo_core::redact::redact_text;
use chrono::Utc;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

const MAX_NON_STREAM_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const SSE_CHANNEL_CAPACITY: usize = 32;

const DROP_REQUEST_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
];

const DROP_RESPONSE_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "set-cookie",
    "content-length",
];

pub fn headers_to_btreemap(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in headers {
        if let Ok(s) = v.to_str() {
            map.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    map
}

pub fn build_resource_uri(rt: &RuntimeState, headers: &HeaderMap, norm_path: &str) -> String {
    if let Some(ref oauth) = rt.config.identity.oauth21
        && !oauth.public_base_url.trim().is_empty()
    {
        return format!(
            "{}{}",
            oauth.public_base_url.trim_end_matches('/'),
            norm_path
        );
    }
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let proto = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("http");
        return format!("{proto}://{host}{norm_path}");
    }
    norm_path.to_string()
}

pub fn auth_error_response(err: &AuthError) -> Response {
    let status = StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::UNAUTHORIZED);
    let body = ApiEnvelope::<serde_json::Value>::err(
        "auth_denied",
        ErrorClass::AuthDenied,
        redact_text(&err.to_string()),
    );
    let mut resp = (status, Json(body)).into_response();
    if let Some(www) = err.www_authenticate()
        && let Ok(hv) = HeaderValue::from_str(www)
    {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
    }
    resp
}

/// Handles a dynamically matched Virtual MCP Data-Plane request (Streamable HTTP + SSE).
pub async fn handle_mcp_proxy(
    state: Arc<KernelState>,
    rt: Arc<RuntimeState>,
    profile: McpProfileConfig,
    req: Request,
) -> Response {
    let started = Instant::now();
    let req_id = uuid::Uuid::new_v4().simple().to_string();
    let method = req.method().clone();
    let norm_path = normalize_route_path(req.uri().path());

    if !matches!(method, Method::POST | Method::GET | Method::DELETE) {
        let mut resp = (
            StatusCode::METHOD_NOT_ALLOWED,
            Json(ApiEnvelope::<serde_json::Value>::err(
                "method_not_allowed",
                ErrorClass::PolicyBlocked,
                "only GET, POST, DELETE are permitted for MCP endpoints",
            )),
        )
            .into_response();
        resp.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, POST, DELETE"));
        return resp;
    }

    let req_headers_map = headers_to_btreemap(req.headers());

    // 1. Mandatory authentication via IdentitySlot (unless profile explicitly declares anonymous/none).
    if !profile.auth_scheme.is_anonymous() {
        let auth_req = AuthRequest {
            method: method.as_str().to_string(),
            path: norm_path.clone(),
            authorization: req_headers_map.get("authorization").cloned(),
            headers: req_headers_map.clone(),
            required_scheme: Some(profile.auth_scheme),
            resource_uri: Some(build_resource_uri(&rt, req.headers(), &norm_path)),
        };
        if let Err(auth_err) = rt.modules.identity().authenticate(&auth_req).await {
            state.emit_pulse(StreamEvent {
                ts: Utc::now(),
                req_id,
                source: format!("ai_pipe:{}", profile.id),
                endpoint_id: Some(profile.upstream_id.clone()),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Warn,
                status: Some(auth_err.http_status()),
                err_class: ErrorClass::AuthDenied,
                ttft_ms: None,
                total_ms: Some(started.elapsed().as_millis() as u64),
                bytes: None,
                redacted_summary: format!("{method} {norm_path} auth denied"),
            });
            return auth_error_response(&auth_err);
        }
    }

    // 2. Track active_streams across the entire request / SSE lifetime.
    let stream_guard = state.acquire_stream_guard();

    // 3. Collect bounded request body.
    let max_body = rt.config.server.max_request_body_bytes.max(1024);
    let (parts, body) = req.into_parts();
    let raw_body = match axum::body::to_bytes(body, max_body).await {
        Ok(b) => b,
        Err(_) => {
            state.emit_pulse(StreamEvent {
                ts: Utc::now(),
                req_id,
                source: format!("ai_pipe:{}", profile.id),
                endpoint_id: Some(profile.upstream_id.clone()),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Warn,
                status: Some(StatusCode::PAYLOAD_TOO_LARGE.as_u16()),
                err_class: ErrorClass::PolicyBlocked,
                ttft_ms: None,
                total_ms: Some(started.elapsed().as_millis() as u64),
                bytes: None,
                redacted_summary: format!("{method} {norm_path} request body exceeds limit"),
            });
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(ApiEnvelope::<serde_json::Value>::err(
                    "payload_too_large",
                    ErrorClass::PolicyBlocked,
                    "request body exceeds max_request_body_bytes",
                )),
            )
                .into_response();
        }
    };

    let parsed_json: Option<serde_json::Value> = if !raw_body.is_empty() {
        serde_json::from_slice(&raw_body).ok()
    } else {
        None
    };

    // 4. Inspect request via AiPipeSlot (strip bad headers, inject profile headers, block disallowed tools).
    let decision = rt.modules.ai_pipe().inspect_mcp_request(
        &profile.id,
        &req_headers_map,
        parsed_json.as_ref(),
    );

    let (outbound_body, stripped_headers, injected_headers, tool_name) = match decision {
        McpInspectDecision::Block {
            err_class,
            http_status,
            jsonrpc_error,
            reason,
        } => {
            state.emit_pulse(StreamEvent {
                ts: Utc::now(),
                req_id,
                source: format!("ai_pipe:{}", profile.id),
                endpoint_id: Some(profile.upstream_id.clone()),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Warn,
                status: Some(http_status),
                err_class,
                ttft_ms: None,
                total_ms: Some(started.elapsed().as_millis() as u64),
                bytes: None,
                redacted_summary: format!("{method} {norm_path} blocked: {}", redact_text(&reason)),
            });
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

    // 5. Resolve configured upstream & build non-keepalive HTTP request.
    let Some(upstream) = rt
        .config
        .ai_pipe
        .upstreams
        .iter()
        .find(|u| u.id == profile.upstream_id)
        .cloned()
    else {
        state.emit_pulse(StreamEvent {
            ts: Utc::now(),
            req_id,
            source: format!("ai_pipe:{}", profile.id),
            endpoint_id: Some(profile.upstream_id.clone()),
            kind: StreamKind::GatewayPulse,
            severity: Severity::Critical,
            status: Some(StatusCode::BAD_GATEWAY.as_u16()),
            err_class: ErrorClass::UpstreamError,
            ttft_ms: None,
            total_ms: Some(started.elapsed().as_millis() as u64),
            bytes: None,
            redacted_summary: format!("unknown upstream_id '{}'", profile.upstream_id),
        });
        return (
            StatusCode::BAD_GATEWAY,
            Json(ApiEnvelope::<serde_json::Value>::err(
                "upstream_not_configured",
                ErrorClass::UpstreamError,
                "upstream MCP server not configured",
            )),
        )
            .into_response();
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
            state.emit_pulse(StreamEvent {
                ts: Utc::now(),
                req_id,
                source: format!("ai_pipe:{}", profile.id),
                endpoint_id: Some(upstream.id.clone()),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Critical,
                status: Some(StatusCode::SERVICE_UNAVAILABLE.as_u16()),
                err_class: ErrorClass::AuthDenied,
                ttft_ms: None,
                total_ms: Some(started.elapsed().as_millis() as u64),
                bytes: None,
                redacted_summary: format!("upstream '{}' credentials unavailable", upstream.id),
            });
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ApiEnvelope::<serde_json::Value>::err(
                    "upstream_credentials_unavailable",
                    ErrorClass::AuthDenied,
                    "upstream credentials unavailable",
                )),
            )
                .into_response();
        }
    };

    let target_url = build_upstream_url(&upstream.url, parts.uri.query());
    let client = if upstream.disable_keepalive {
        &state.loopback_client
    } else {
        &state.keepalive_client
    };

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
            state.emit_pulse(StreamEvent {
                ts: Utc::now(),
                req_id,
                source: format!("ai_pipe:{}", profile.id),
                endpoint_id: Some(upstream.id.clone()),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Critical,
                status: Some(StatusCode::BAD_GATEWAY.as_u16()),
                err_class: ErrorClass::UpstreamError,
                ttft_ms: None,
                total_ms: Some(started.elapsed().as_millis() as u64),
                bytes: None,
                redacted_summary: format!("{method} {norm_path} upstream unreachable"),
            });
            return (
                StatusCode::BAD_GATEWAY,
                Json(ApiEnvelope::<serde_json::Value>::err(
                    "upstream_unavailable",
                    ErrorClass::UpstreamError,
                    "upstream MCP server unavailable",
                )),
            )
                .into_response();
        }
        Err(_) => {
            state.emit_pulse(StreamEvent {
                ts: Utc::now(),
                req_id,
                source: format!("ai_pipe:{}", profile.id),
                endpoint_id: Some(upstream.id.clone()),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Critical,
                status: Some(StatusCode::GATEWAY_TIMEOUT.as_u16()),
                err_class: ErrorClass::UpstreamTimeout,
                ttft_ms: None,
                total_ms: Some(started.elapsed().as_millis() as u64),
                bytes: None,
                redacted_summary: format!("{method} {norm_path} upstream timed out"),
            });
            return (
                StatusCode::GATEWAY_TIMEOUT,
                Json(ApiEnvelope::<serde_json::Value>::err(
                    "upstream_timeout",
                    ErrorClass::UpstreamTimeout,
                    "upstream MCP server timed out",
                )),
            )
                .into_response();
        }
    };

    let ttft_ms = started.elapsed().as_millis() as u64;
    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = upstream_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut out_headers = copy_safe_response_headers(upstream_resp.headers());

    // 6A. Stream SSE responses while rewriting JSON-RPC `data:` frames and holding ActiveStreamGuard!
    if content_type.contains("text/event-stream") {
        out_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        out_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        out_headers.insert(
            HeaderName::from_static("x-accel-buffering"),
            HeaderValue::from_static("no"),
        );

        let (tx, rx) =
            mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(SSE_CHANNEL_CAPACITY);
        let state_bg = Arc::clone(&state);
        let rt_bg = Arc::clone(&rt);
        let profile_id = profile.id.clone();
        let upstream_id = upstream.id.clone();
        let method_str = method.to_string();
        let path_bg = norm_path.clone();

        tokio::spawn(async move {
            // Keep ActiveStreamGuard alive for the ENTIRE SSE stream duration!
            let _active_guard = stream_guard;
            let mut shutdown_rx = state_bg.subscribe_shutdown();
            let mut resp = upstream_resp;
            let mut buffer = Vec::<u8>::new();
            let mut total_bytes: u64 = 0;
            let mut any_truncated = false;
            let mut client_disconnected = false;
            let mut upstream_stream_err = false;

            if !*shutdown_rx.borrow_and_update() {
                loop {
                    tokio::select! {
                        biased;
                        _ = tx.closed() => {
                            client_disconnected = true;
                            break;
                        }
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        chunk_res = resp.chunk() => {
                            match chunk_res {
                                Ok(Some(chunk)) => {
                                    buffer.extend_from_slice(&chunk);
                                    while let Some((frame_end, delim_len)) = find_sse_frame_end(&buffer) {
                                        let frame_bytes: Vec<u8> = buffer.drain(..frame_end + delim_len).collect();
                                        let raw_frame = String::from_utf8_lossy(&frame_bytes);
                                        let (rewritten, truncated) = rewrite_sse_frame(&rt_bg, &profile_id, &raw_frame);
                                        if truncated {
                                            any_truncated = true;
                                        }
                                        let out_bytes = Bytes::from(rewritten);
                                        total_bytes = total_bytes.saturating_add(out_bytes.len() as u64);
                                        if tx.send(Ok(out_bytes)).await.is_err() {
                                            client_disconnected = true;
                                            break;
                                        }
                                    }
                                    if client_disconnected {
                                        break;
                                    }
                                }
                                Ok(None) => break,
                                Err(_) => {
                                    upstream_stream_err = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            if !client_disconnected && !upstream_stream_err && !buffer.is_empty() {
                let tail = String::from_utf8_lossy(&buffer);
                let (rewritten, truncated) = rewrite_sse_frame(&rt_bg, &profile_id, &tail);
                if truncated {
                    any_truncated = true;
                }
                let out_bytes = Bytes::from(rewritten);
                total_bytes = total_bytes.saturating_add(out_bytes.len() as u64);
                let _ = tx.send(Ok(out_bytes)).await;
            }

            let err_class = if upstream_stream_err {
                ErrorClass::UpstreamError
            } else if any_truncated {
                ErrorClass::Truncated
            } else if status.as_u16() >= 400 {
                ErrorClass::UpstreamError
            } else {
                ErrorClass::None
            };
            let tool_suffix = tool_name
                .as_deref()
                .map(|t| format!(" tool={t}"))
                .unwrap_or_default();
            let err_suffix = if upstream_stream_err {
                " [mid-stream error]"
            } else {
                ""
            };
            state_bg.emit_pulse(StreamEvent {
                ts: Utc::now(),
                req_id,
                source: format!("ai_pipe:{profile_id}"),
                endpoint_id: Some(upstream_id),
                kind: StreamKind::GatewayPulse,
                severity: if upstream_stream_err || status.as_u16() >= 500 {
                    Severity::Critical
                } else if status.as_u16() >= 400 || any_truncated {
                    Severity::Warn
                } else {
                    Severity::Ok
                },
                status: Some(status.as_u16()),
                err_class,
                ttft_ms: Some(ttft_ms),
                total_ms: Some(started.elapsed().as_millis() as u64),
                bytes: Some(total_bytes),
                redacted_summary: format!(
                    "{method_str} {path_bg} [sse]{tool_suffix}{err_suffix} -> {}",
                    status.as_u16()
                ),
            });
        });

        let body = Body::from_stream(ReceiverStream::new(rx));
        let mut response = Response::new(body);
        *response.status_mut() = status;
        *response.headers_mut() = out_headers;
        return response;
    }

    // 6B. Non-streaming response (`application/json` or plain text) with bounded body read timeout.
    let raw_resp_bytes = match tokio::time::timeout(
        connect_timeout,
        read_reqwest_body_bounded(upstream_resp, MAX_NON_STREAM_RESPONSE_BYTES),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => {
            drop(stream_guard);
            state.emit_pulse(StreamEvent {
                ts: Utc::now(),
                req_id,
                source: format!("ai_pipe:{}", profile.id),
                endpoint_id: Some(upstream.id.clone()),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Critical,
                status: Some(StatusCode::BAD_GATEWAY.as_u16()),
                err_class: ErrorClass::UpstreamError,
                ttft_ms: Some(ttft_ms),
                total_ms: Some(started.elapsed().as_millis() as u64),
                bytes: None,
                redacted_summary: format!("{method} {norm_path} upstream body read error"),
            });
            return (
                StatusCode::BAD_GATEWAY,
                Json(ApiEnvelope::<serde_json::Value>::err(
                    "upstream_read_error",
                    ErrorClass::UpstreamError,
                    "failed reading upstream response",
                )),
            )
                .into_response();
        }
        Err(_) => {
            drop(stream_guard);
            state.emit_pulse(StreamEvent {
                ts: Utc::now(),
                req_id,
                source: format!("ai_pipe:{}", profile.id),
                endpoint_id: Some(upstream.id.clone()),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Critical,
                status: Some(StatusCode::GATEWAY_TIMEOUT.as_u16()),
                err_class: ErrorClass::UpstreamTimeout,
                ttft_ms: Some(ttft_ms),
                total_ms: Some(started.elapsed().as_millis() as u64),
                bytes: None,
                redacted_summary: format!("{method} {norm_path} upstream body read timed out"),
            });
            return (
                StatusCode::GATEWAY_TIMEOUT,
                Json(ApiEnvelope::<serde_json::Value>::err(
                    "upstream_timeout",
                    ErrorClass::UpstreamTimeout,
                    "upstream response body timed out",
                )),
            )
                .into_response();
        }
    };

    let (final_bytes, truncated) = if content_type.contains("application/json")
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw_resp_bytes)
    {
        let rewrite = rt.modules.ai_pipe().rewrite_mcp_response(&profile.id, val);
        let encoded = serde_json::to_vec(&rewrite.body).unwrap_or(raw_resp_bytes);
        (encoded, rewrite.truncated)
    } else if content_type.starts_with("text/")
        && let Ok(text) = std::str::from_utf8(&raw_resp_bytes)
    {
        let (clean, trunc) = rt
            .modules
            .ai_pipe()
            .truncate_text_response(&profile.id, text);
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
    let tool_suffix = tool_name
        .as_deref()
        .map(|t| format!(" tool={t}"))
        .unwrap_or_default();

    drop(stream_guard);
    state.emit_pulse(StreamEvent {
        ts: Utc::now(),
        req_id,
        source: format!("ai_pipe:{}", profile.id),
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
        redacted_summary: format!("{method} {norm_path}{tool_suffix} -> {}", status.as_u16()),
    });

    let mut response = Response::new(Body::from(final_bytes));
    *response.status_mut() = status;
    *response.headers_mut() = out_headers;
    response
}

/// Handles `GET /v1/models` returning enabled logical model contracts.
pub async fn handle_v1_models(state: Arc<KernelState>, req: Request) -> Response {
    let rt = state.runtime.load_full();
    let (parts, _body) = req.into_parts();
    if let Err(resp) = authenticate_model_request(&state, &rt, &parts).await {
        return resp;
    }

    let data: Vec<serde_json::Value> = rt
        .config
        .ai_pipe
        .model_aliases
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

/// Handles `POST /v1/chat/completions` and `POST /v1/responses` via `AiPipeSlot::route_model`.
pub async fn handle_v1_model_proxy(
    state: Arc<KernelState>,
    subpath: &'static str,
    req: Request,
) -> Response {
    let started = Instant::now();
    let req_id = uuid::Uuid::new_v4().simple().to_string();
    let rt = state.runtime.load_full();
    let (parts, body) = req.into_parts();

    let principal = match authenticate_model_request(&state, &rt, &parts).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let stream_guard = state.acquire_stream_guard();
    let max_body = rt.config.server.max_request_body_bytes.max(1024);
    let raw_body = match axum::body::to_bytes(body, max_body).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(ApiEnvelope::<serde_json::Value>::err(
                    "payload_too_large",
                    ErrorClass::PolicyBlocked,
                    "request body exceeds limit",
                )),
            )
                .into_response();
        }
    };

    let mut payload: serde_json::Value = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiEnvelope::<serde_json::Value>::err(
                    "invalid_json",
                    ErrorClass::PolicyBlocked,
                    "expected JSON request body",
                )),
            )
                .into_response();
        }
    };

    let alias = payload
        .get("model")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if alias.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiEnvelope::<serde_json::Value>::err(
                "missing_model",
                ErrorClass::PolicyBlocked,
                "missing 'model' field",
            )),
        )
            .into_response();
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

    match rt.modules.ai_pipe().route_model(&route_req) {
        ModelRouteDecision::Deny {
            err_class,
            http_status,
            reason,
        } => {
            let status = StatusCode::from_u16(http_status).unwrap_or(StatusCode::FORBIDDEN);
            state.emit_pulse(StreamEvent {
                ts: Utc::now(),
                req_id,
                source: "ai_pipe:models".to_string(),
                endpoint_id: Some(alias),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Warn,
                status: Some(status.as_u16()),
                err_class,
                ttft_ms: None,
                total_ms: Some(started.elapsed().as_millis() as u64),
                bytes: None,
                redacted_summary: format!("POST /v1/{subpath} denied: {}", redact_text(&reason)),
            });
            (
                status,
                Json(ApiEnvelope::<serde_json::Value>::err(
                    "model_route_denied",
                    err_class,
                    redact_text(&reason),
                )),
            )
                .into_response()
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

            let upstream_cfg = rt
                .config
                .ai_pipe
                .upstreams
                .iter()
                .find(|u| u.id == upstream_id);
            let disable_keepalive = upstream_cfg.is_none_or(|u| u.disable_keepalive);
            let upstream_timeout =
                Duration::from_secs(upstream_cfg.map(|u| u.timeout_secs.max(1)).unwrap_or(120));
            let client = if disable_keepalive {
                &state.loopback_client
            } else {
                &state.keepalive_client
            };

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
                    state.emit_pulse(StreamEvent {
                        ts: Utc::now(),
                        req_id,
                        source: "ai_pipe:models".to_string(),
                        endpoint_id: Some(upstream_id),
                        kind: StreamKind::GatewayPulse,
                        severity: Severity::Critical,
                        status: Some(StatusCode::BAD_GATEWAY.as_u16()),
                        err_class: ErrorClass::UpstreamError,
                        ttft_ms: None,
                        total_ms: Some(started.elapsed().as_millis() as u64),
                        bytes: None,
                        redacted_summary: format!("POST /v1/{subpath} model upstream unreachable"),
                    });
                    return (
                        StatusCode::BAD_GATEWAY,
                        Json(ApiEnvelope::<serde_json::Value>::err(
                            "upstream_unavailable",
                            ErrorClass::UpstreamError,
                            "model upstream unavailable",
                        )),
                    )
                        .into_response();
                }
                Err(_) => {
                    state.emit_pulse(StreamEvent {
                        ts: Utc::now(),
                        req_id,
                        source: "ai_pipe:models".to_string(),
                        endpoint_id: Some(upstream_id),
                        kind: StreamKind::GatewayPulse,
                        severity: Severity::Critical,
                        status: Some(StatusCode::GATEWAY_TIMEOUT.as_u16()),
                        err_class: ErrorClass::UpstreamTimeout,
                        ttft_ms: None,
                        total_ms: Some(started.elapsed().as_millis() as u64),
                        bytes: None,
                        redacted_summary: format!("POST /v1/{subpath} model upstream timed out"),
                    });
                    return (
                        StatusCode::GATEWAY_TIMEOUT,
                        Json(ApiEnvelope::<serde_json::Value>::err(
                            "upstream_timeout",
                            ErrorClass::UpstreamTimeout,
                            "model upstream timed out",
                        )),
                    )
                        .into_response();
                }
            };

            let ttft_ms = started.elapsed().as_millis() as u64;
            let status = StatusCode::from_u16(upstream_resp.status().as_u16())
                .unwrap_or(StatusCode::BAD_GATEWAY);
            let content_type = upstream_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            let out_headers = copy_safe_response_headers(upstream_resp.headers());

            if content_type.contains("text/event-stream") {
                let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(
                    SSE_CHANNEL_CAPACITY,
                );
                let state_bg = Arc::clone(&state);
                tokio::spawn(async move {
                    let _guard = stream_guard;
                    let mut shutdown_rx = state_bg.subscribe_shutdown();
                    let mut resp = upstream_resp;
                    let mut total_bytes = 0u64;
                    let mut upstream_stream_err = false;
                    if !*shutdown_rx.borrow_and_update() {
                        loop {
                            tokio::select! {
                                biased;
                                _ = tx.closed() => break,
                                changed = shutdown_rx.changed() => {
                                    if changed.is_err() || *shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                                chunk_res = resp.chunk() => {
                                    match chunk_res {
                                        Ok(Some(chunk)) => {
                                            total_bytes = total_bytes.saturating_add(chunk.len() as u64);
                                            if tx.send(Ok(chunk)).await.is_err() {
                                                break;
                                            }
                                        }
                                        Ok(None) => break,
                                        Err(_) => {
                                            upstream_stream_err = true;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    let err_suffix = if upstream_stream_err {
                        " [mid-stream error]"
                    } else {
                        ""
                    };
                    state_bg.emit_pulse(StreamEvent {
                        ts: Utc::now(),
                        req_id,
                        source: "ai_pipe:models".to_string(),
                        endpoint_id: Some(upstream_id),
                        kind: StreamKind::GatewayPulse,
                        severity: if upstream_stream_err || status.as_u16() >= 500 {
                            Severity::Critical
                        } else if status.as_u16() >= 400 {
                            Severity::Warn
                        } else {
                            Severity::Ok
                        },
                        status: Some(status.as_u16()),
                        err_class: if upstream_stream_err || status.as_u16() >= 400 {
                            ErrorClass::UpstreamError
                        } else {
                            ErrorClass::None
                        },
                        ttft_ms: Some(ttft_ms),
                        total_ms: Some(started.elapsed().as_millis() as u64),
                        bytes: Some(total_bytes),
                        redacted_summary: format!(
                            "POST /v1/{subpath} alias={alias} -> {upstream_model}{err_suffix} ({})",
                            status.as_u16()
                        ),
                    });
                });

                let mut response = Response::new(Body::from_stream(ReceiverStream::new(rx)));
                *response.status_mut() = status;
                *response.headers_mut() = out_headers;
                response
            } else {
                let bytes = match tokio::time::timeout(
                    upstream_timeout,
                    read_reqwest_body_bounded(upstream_resp, MAX_NON_STREAM_RESPONSE_BYTES),
                )
                .await
                {
                    Ok(Ok(b)) => b,
                    Ok(Err(_)) => {
                        drop(stream_guard);
                        state.emit_pulse(StreamEvent {
                            ts: Utc::now(),
                            req_id,
                            source: "ai_pipe:models".to_string(),
                            endpoint_id: Some(upstream_id),
                            kind: StreamKind::GatewayPulse,
                            severity: Severity::Critical,
                            status: Some(StatusCode::BAD_GATEWAY.as_u16()),
                            err_class: ErrorClass::UpstreamError,
                            ttft_ms: Some(ttft_ms),
                            total_ms: Some(started.elapsed().as_millis() as u64),
                            bytes: None,
                            redacted_summary: format!(
                                "POST /v1/{subpath} alias={alias} upstream body read error"
                            ),
                        });
                        return (
                            StatusCode::BAD_GATEWAY,
                            Json(ApiEnvelope::<serde_json::Value>::err(
                                "upstream_read_error",
                                ErrorClass::UpstreamError,
                                "failed reading model upstream response",
                            )),
                        )
                            .into_response();
                    }
                    Err(_) => {
                        drop(stream_guard);
                        state.emit_pulse(StreamEvent {
                            ts: Utc::now(),
                            req_id,
                            source: "ai_pipe:models".to_string(),
                            endpoint_id: Some(upstream_id),
                            kind: StreamKind::GatewayPulse,
                            severity: Severity::Critical,
                            status: Some(StatusCode::GATEWAY_TIMEOUT.as_u16()),
                            err_class: ErrorClass::UpstreamTimeout,
                            ttft_ms: Some(ttft_ms),
                            total_ms: Some(started.elapsed().as_millis() as u64),
                            bytes: None,
                            redacted_summary: format!(
                                "POST /v1/{subpath} alias={alias} upstream body read timed out"
                            ),
                        });
                        return (
                            StatusCode::GATEWAY_TIMEOUT,
                            Json(ApiEnvelope::<serde_json::Value>::err(
                                "upstream_timeout",
                                ErrorClass::UpstreamTimeout,
                                "model upstream response body timed out",
                            )),
                        )
                            .into_response();
                    }
                };
                let total_bytes = bytes.len() as u64;
                drop(stream_guard);
                state.emit_pulse(StreamEvent {
                    ts: Utc::now(),
                    req_id,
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
                    redacted_summary: format!(
                        "POST /v1/{subpath} alias={alias} -> {upstream_model} ({})",
                        status.as_u16()
                    ),
                });
                let mut response = Response::new(Body::from(bytes));
                *response.status_mut() = status;
                *response.headers_mut() = out_headers;
                response
            }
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
            state.emit_pulse(StreamEvent {
                ts: Utc::now(),
                req_id: uuid::Uuid::new_v4().simple().to_string(),
                source: "ai_pipe:models".to_string(),
                endpoint_id: None,
                kind: StreamKind::GatewayPulse,
                severity: Severity::Warn,
                status: Some(err.http_status()),
                err_class: ErrorClass::AuthDenied,
                ttft_ms: None,
                total_ms: None,
                bytes: None,
                redacted_summary: format!("{} {norm_path} auth denied", parts.method),
            });
            Err(auth_error_response(&err))
        }
    }
}

fn build_upstream_headers(
    rt: &RuntimeState,
    incoming: &HeaderMap,
    profile: &McpProfileConfig,
    upstream: &AiUpstreamConfig,
    slot_stripped: &[String],
    slot_injected: &BTreeMap<String, String>,
) -> anyhow::Result<HeaderMap> {
    let mut strip_set: HashSet<String> = DROP_REQUEST_HEADERS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for h in &profile.strip_headers {
        strip_set.insert(h.trim().to_ascii_lowercase());
    }
    for h in slot_stripped {
        strip_set.insert(h.trim().to_ascii_lowercase());
    }

    let mut out = HeaderMap::new();
    for (name, val) in incoming {
        let lower = name.as_str().to_ascii_lowercase();
        if strip_set.contains(&lower) {
            continue;
        }
        out.append(name.clone(), val.clone());
    }

    // Apply upstream auth mode (never forward client JWT unless explicitly passthrough).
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

    // Inject profile headers + slot-computed headers.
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

fn copy_safe_response_headers(src: &HeaderMap) -> HeaderMap {
    let drop: HashSet<&str> = DROP_RESPONSE_HEADERS.iter().copied().collect();
    let mut out = HeaderMap::new();
    for (name, val) in src {
        let lower = name.as_str().to_ascii_lowercase();
        if drop.contains(lower.as_str()) {
            continue;
        }
        out.append(name.clone(), val.clone());
    }
    out
}

async fn read_reqwest_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            anyhow::bail!("upstream response exceeded max limit");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn find_sse_frame_end(buf: &[u8]) -> Option<(usize, usize)> {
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

/// Rewrites JSON-RPC `data:` frames inside an SSE event block via `AiPipeSlot::rewrite_mcp_response`.
pub fn rewrite_sse_frame(rt: &RuntimeState, profile_id: &str, raw_frame: &str) -> (String, bool) {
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

    let rewrite = rt
        .modules
        .ai_pipe()
        .rewrite_mcp_response(profile_id, json_val);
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
