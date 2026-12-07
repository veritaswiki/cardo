//! Core Virtual MCP proxy forwarding pipeline: auth, policy inspection,
//! upstream HTTP/SSE execution, budget enforcement, and telemetry pulse emission.

use super::{
    build_unwrapped_sse_json_response, build_upstream_headers, build_upstream_url,
    principal_satisfies_profile_scopes, unwrap_sse_json_frame,
};
use crate::http_util::{
    PulseParams, api_err, auth_error_response, build_resource_uri, emit_workspace_pulse,
    headers_to_btreemap, overloaded_503_response, read_body_bounded, scrub_text,
};
use crate::proxy::{
    BodyReadError, MAX_NON_STREAM_RESPONSE_BYTES, SseMode, SseStreamSpec, contains_ascii_ci,
    copy_safe_response_headers, read_non_stream_body_with_timeout, select_upstream_client,
    starts_with_ascii_ci, stream_sse_response,
};
use crate::state::{KernelState, RuntimeState};
use crate::tenant::OperatorTokenEntry;
use axum::Json;
use axum::body::Body;
use axum::extract::Request;
use axum::http::header::HeaderValue;
use axum::http::{Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use cardo_core::config::McpProfileConfig;
use cardo_core::model::{ErrorClass, Severity, StreamKind};
use cardo_core::module::{AuthRequest, McpInspectDecision};
use cardo_core::redact::redact_json_value;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct McpPulseCtx {
    workspace_id: Option<String>,
    used_token_id: Option<String>,
    req_id: String,
    source: String,
    endpoint_id: String,
    started: Instant,
}

impl McpPulseCtx {
    #[allow(clippy::too_many_arguments)]
    fn emit(
        self,
        state: &KernelState,
        severity: Severity,
        status: u16,
        err_class: ErrorClass,
        ttft_ms: Option<u64>,
        bytes: Option<u64>,
        summary: &str,
    ) {
        emit_workspace_pulse(
            state,
            self.workspace_id,
            self.used_token_id,
            PulseParams {
                req_id: Some(self.req_id),
                source: self.source,
                endpoint_id: Some(self.endpoint_id),
                kind: StreamKind::GatewayPulse,
                severity,
                status: Some(status),
                err_class,
                ttft_ms,
                total_ms: Some(self.started.elapsed().as_millis() as u64),
                bytes,
                summary,
            },
        );
    }
}

pub(super) async fn handle_mcp_proxy_inner(
    state: Arc<KernelState>,
    rt: Arc<RuntimeState>,
    token: Option<OperatorTokenEntry>,
    profile: McpProfileConfig,
    norm_path: String,
    req: Request,
) -> Response {
    let method = req.method().clone();
    let pulse = McpPulseCtx {
        workspace_id: None,
        used_token_id: token.as_ref().map(|t| t.token_id.clone()),
        req_id: uuid::Uuid::new_v4().simple().to_string(),
        source: format!("ai_pipe:{}", profile.id),
        endpoint_id: profile.upstream_id.clone(),
        started: Instant::now(),
    };

    if method == Method::OPTIONS {
        return build_mcp_cors_preflight_response(req.headers());
    }

    if !matches!(method, Method::POST | Method::GET | Method::DELETE) {
        let mut resp = api_err(
            &rt,
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            ErrorClass::PolicyBlocked,
            "only GET, POST, DELETE, OPTIONS are permitted for MCP endpoints",
        );
        resp.headers_mut().insert(
            header::ALLOW,
            HeaderValue::from_static("GET, POST, DELETE, OPTIONS"),
        );
        return resp;
    }

    let req_headers_map = headers_to_btreemap(req.headers());

    // 1. Global IdentitySlot authentication (only for global non-tenant profiles).
    if token.is_none() && !profile.auth_scheme.is_anonymous() {
        let auth_req = AuthRequest {
            method: method.as_str().to_string(),
            path: norm_path.clone(),
            authorization: req_headers_map.get("authorization").cloned(),
            headers: req_headers_map.clone(),
            required_scheme: Some(profile.auth_scheme),
            resource_uri: Some(build_resource_uri(&rt, req.headers(), &norm_path)),
        };
        match rt.modules.identity().authenticate(&auth_req).await {
            Ok(principal) => {
                if !principal_satisfies_profile_scopes(
                    principal.scheme,
                    &principal.scopes,
                    &profile.scopes,
                ) {
                    let summary = format!("{method} {norm_path} insufficient_scope");
                    pulse.emit(
                        &state,
                        Severity::Warn,
                        StatusCode::FORBIDDEN.as_u16(),
                        ErrorClass::AuthDenied,
                        None,
                        None,
                        &summary,
                    );
                    return api_err(
                        &rt,
                        StatusCode::FORBIDDEN,
                        "insufficient_scope",
                        ErrorClass::AuthDenied,
                        format!(
                            "missing required scope(s): [{}]; re-authenticate with the required scope",
                            profile.scopes.join(", ")
                        ),
                    );
                }
            }
            Err(auth_err) => {
                let summary = format!("{method} {norm_path} auth denied");
                pulse.emit(
                    &state,
                    Severity::Warn,
                    auth_err.http_status(),
                    ErrorClass::AuthDenied,
                    None,
                    None,
                    &summary,
                );
                return auth_error_response(&rt, &auth_err);
            }
        }
    }

    // 2. Bounded Yang-plane inflight limiter + active_streams RAII tracking.
    let Some(stream_guard) = state.try_acquire_stream_guard(&rt) else {
        let summary = format!("{method} {norm_path} overloaded (max_inflight_streams reached)");
        pulse.emit(
            &state,
            Severity::Warn,
            StatusCode::SERVICE_UNAVAILABLE.as_u16(),
            ErrorClass::RateLimited,
            None,
            None,
            &summary,
        );
        return overloaded_503_response(&rt);
    };

    // 3. Collect dynamically bounded request body.
    let (parts, body) = req.into_parts();
    let raw_body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => {
            let summary = format!("{method} {norm_path} request body exceeds limit");
            pulse.emit(
                &state,
                Severity::Warn,
                StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
                ErrorClass::PolicyBlocked,
                None,
                None,
                &summary,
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
    let decision = rt.modules.ai_pipe().inspect_mcp_request(
        &profile.id,
        &req_headers_map,
        parsed_json.as_ref(),
    );

    let (outbound_body, stripped_headers, injected_headers, tool_name) = match decision {
        McpInspectDecision::Block {
            err_class,
            http_status,
            mut jsonrpc_error,
            reason,
        } => {
            let clean_reason = scrub_text(&rt, &reason);
            let summary = format!("{method} {norm_path} blocked: {clean_reason}");
            pulse.emit(
                &state,
                Severity::Warn,
                http_status,
                err_class,
                None,
                None,
                &summary,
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
    let upstream_opt = rt
        .config
        .ai_pipe
        .upstreams
        .iter()
        .find(|u| u.id == profile.upstream_id)
        .cloned();
    let Some(upstream) = upstream_opt else {
        let summary = format!("unknown upstream_id '{}'", profile.upstream_id);
        pulse.emit(
            &state,
            Severity::Critical,
            StatusCode::BAD_GATEWAY.as_u16(),
            ErrorClass::UpstreamError,
            None,
            None,
            &summary,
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
            pulse.emit(
                &state,
                Severity::Critical,
                StatusCode::SERVICE_UNAVAILABLE.as_u16(),
                ErrorClass::AuthDenied,
                None,
                None,
                &summary,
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
            pulse.emit(
                &state,
                Severity::Critical,
                StatusCode::BAD_GATEWAY.as_u16(),
                ErrorClass::UpstreamError,
                None,
                None,
                &summary,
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
            pulse.emit(
                &state,
                Severity::Critical,
                StatusCode::GATEWAY_TIMEOUT.as_u16(),
                ErrorClass::UpstreamTimeout,
                None,
                None,
                &summary,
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

    let ttft_ms = pulse.started.elapsed().as_millis() as u64;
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

    if is_sse && profile.unwrap_sse_json {
        let raw_sse = match read_non_stream_body_with_timeout(
            upstream_resp,
            connect_timeout,
            MAX_NON_STREAM_RESPONSE_BYTES,
        )
        .await
        {
            Ok(b) => b,
            Err(BodyReadError::ReadFailed) => {
                drop(stream_guard);
                let summary = format!(
                    "{method} {norm_path} [sse-unwrap]{tool_suffix} upstream body read error"
                );
                pulse.emit(
                    &state,
                    Severity::Critical,
                    StatusCode::BAD_GATEWAY.as_u16(),
                    ErrorClass::UpstreamError,
                    Some(ttft_ms),
                    None,
                    &summary,
                );
                return api_err(
                    &rt,
                    StatusCode::BAD_GATEWAY,
                    "upstream_sse_read_error",
                    ErrorClass::UpstreamError,
                    "failed reading upstream SSE response for JSON unwrapping",
                );
            }
            Err(BodyReadError::Timeout) => {
                drop(stream_guard);
                let summary = format!(
                    "{method} {norm_path} [sse-unwrap]{tool_suffix} upstream body read timed out"
                );
                pulse.emit(
                    &state,
                    Severity::Critical,
                    StatusCode::GATEWAY_TIMEOUT.as_u16(),
                    ErrorClass::UpstreamTimeout,
                    Some(ttft_ms),
                    None,
                    &summary,
                );
                return api_err(
                    &rt,
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream_timeout",
                    ErrorClass::UpstreamTimeout,
                    "upstream SSE response body timed out",
                );
            }
        };
        drop(stream_guard);
        if let Some(unwrapped) = unwrap_sse_json_frame(&raw_sse) {
            let mut rewrite = rt
                .modules
                .ai_pipe()
                .rewrite_mcp_response(&profile.id, unwrapped);
            rt.modules.vault_ref().redact_json(&mut rewrite.body);
            redact_json_value(&mut rewrite.body);
            let truncated = rewrite.truncated;
            let total_bytes = serde_json::to_vec(&rewrite.body)
                .map(|buf| buf.len() as u64)
                .unwrap_or(raw_sse.len() as u64);
            let err_class = if truncated {
                ErrorClass::Truncated
            } else if status.as_u16() >= 400 {
                ErrorClass::UpstreamError
            } else {
                ErrorClass::None
            };
            let summary = format!(
                "{method} {norm_path} [sse-unwrap]{tool_suffix} -> {}",
                status.as_u16()
            );
            pulse.emit(
                &state,
                if status.as_u16() >= 500 {
                    Severity::Critical
                } else if status.as_u16() >= 400 || truncated {
                    Severity::Warn
                } else {
                    Severity::Ok
                },
                status.as_u16(),
                err_class,
                Some(ttft_ms),
                Some(total_bytes),
                &summary,
            );
            return build_unwrapped_sse_json_response(status, out_headers, rewrite.body);
        }
        let summary =
            format!("{method} {norm_path} [sse-unwrap]{tool_suffix} invalid SSE JSON frame");
        pulse.emit(
            &state,
            Severity::Critical,
            StatusCode::BAD_GATEWAY.as_u16(),
            ErrorClass::UpstreamError,
            Some(ttft_ms),
            Some(raw_sse.len() as u64),
            &summary,
        );
        return api_err(
            &rt,
            StatusCode::BAD_GATEWAY,
            "invalid_sse_json_frame",
            ErrorClass::UpstreamError,
            "upstream SSE stream did not contain a valid JSON data frame",
        );
    }

    // 6A. Stream SSE responses while rewriting JSON-RPC `data:` frames and holding ActiveStreamGuard!
    if is_sse {
        return stream_sse_response(SseStreamSpec {
            state,
            stream_guard,
            upstream_resp,
            status,
            out_headers,
            req_id: pulse.req_id,
            source: pulse.source,
            endpoint_id: Some(upstream.id),
            workspace_id: pulse.workspace_id,
            used_token_id: pulse.used_token_id,
            summary_prefix: format!("{method} {norm_path} [sse]{tool_suffix}"),
            started: pulse.started,
            ttft_ms,
            mode: SseMode::McpRewrite {
                rt,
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
            pulse.emit(
                &state,
                Severity::Critical,
                StatusCode::BAD_GATEWAY.as_u16(),
                ErrorClass::UpstreamError,
                Some(ttft_ms),
                None,
                &summary,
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
            pulse.emit(
                &state,
                Severity::Critical,
                StatusCode::GATEWAY_TIMEOUT.as_u16(),
                ErrorClass::UpstreamTimeout,
                Some(ttft_ms),
                None,
                &summary,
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
            let rewrite = rt.modules.ai_pipe().rewrite_mcp_response(&profile.id, val);
            let encoded = serde_json::to_vec(&rewrite.body).unwrap_or(raw_resp_bytes);
            (encoded, rewrite.truncated)
        } else if is_text && let Ok(text) = std::str::from_utf8(&raw_resp_bytes) {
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

    drop(stream_guard);
    let summary = format!("{method} {norm_path}{tool_suffix} -> {}", status.as_u16());
    pulse.emit(
        &state,
        if status.as_u16() >= 500 {
            Severity::Critical
        } else if status.as_u16() >= 400 || truncated {
            Severity::Warn
        } else {
            Severity::Ok
        },
        status.as_u16(),
        err_class,
        Some(ttft_ms),
        Some(total_bytes),
        &summary,
    );

    let mut response = Response::new(Body::from(final_bytes));
    *response.status_mut() = status;
    *response.headers_mut() = out_headers;
    response
}

fn build_mcp_cors_preflight_response(req_headers: &axum::http::HeaderMap) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            "GET, POST, DELETE, OPTIONS",
        )
        .header(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            "Authorization, Content-Type, Mcp-Session-Id",
        )
        .header(header::ACCESS_CONTROL_MAX_AGE, "600")
        .header(header::VARY, "Origin");
    if let Some(origin) = req_headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = origin.trim();
        if !trimmed.is_empty() && !trimmed.contains('\r') && !trimmed.contains('\n') {
            builder = builder.header(header::ACCESS_CONTROL_ALLOW_ORIGIN, trimmed);
        }
    }
    builder
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::routing::post;
    use cardo_core::config::CardoConfig;
    use cardo_core::model::{ErrorClass, LogQuery};
    use tokio::net::TcpListener;

    async fn spawn_mock_sse_upstream() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let app = Router::new().route(
            "/mcp",
            post(|body: String| async move {
                let mut headers = HeaderMap::new();
                headers.insert(
                    header::CONTENT_TYPE,
                    header::HeaderValue::from_static("text/event-stream"),
                );
                headers.insert(
                    header::CONTENT_ENCODING,
                    header::HeaderValue::from_static("identity"),
                );
                let payload = if body.contains("tools/list") {
                    concat!(
                        "event: message\n",
                        "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":50}}\n\n",
                        "event: message\n",
                        "data: {\n",
                        "data:   \"jsonrpc\": \"2.0\",\n",
                        "data:   \"id\": 1,\n",
                        "data:   \"result\": {\"tools\": [{\"name\": \"search_docs\"}, {\"name\": \"delete_record\"}]}\n",
                        "data: }\n\n"
                    )
                    .to_string()
                } else if body.contains("big_tool") {
                    let filler = "x".repeat(400);
                    let body_json = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {
                            "content": [{"type": "text", "text": filler}]
                        }
                    });
                    format!("event: message\ndata: {body_json}\n\n")
                } else {
                    "data: [DONE]\n\n".to_string()
                };
                (StatusCode::OK, headers, payload)
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("mock addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn unwrap_sse_json_enforces_rewrite_budget_and_emits_pulses() {
        let (upstream_addr, upstream_handle) = spawn_mock_sse_upstream().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let yaml = format!(
            r#"
server:
  data_dir: "{data_dir}"
ai_pipe:
  upstreams:
    - id: "mock-sse"
      url: "http://{upstream_addr}/mcp"
      auth_mode: "none"
  mcp_profiles:
    - id: "sse-unwrap-prof"
      path: "/mcp/sse-unwrap"
      upstream_id: "mock-sse"
      auth_scheme: "anonymous"
      read_only: true
      deny_tools: ["delete_record"]
      max_response_bytes: 160
      unwrap_sse_json: true
"#,
            data_dir = tmp.path().display(),
            upstream_addr = upstream_addr
        );
        let cfg = CardoConfig::load_from_yaml_str(&yaml).expect("valid config");
        let (addr, state, shutdown_tx) = crate::spawn_test_server(cfg, None, None)
            .await
            .expect("spawn server");

        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("reqwest client");
        let url = format!("http://{addr}/mcp/sse-unwrap");

        let list_resp = client
            .post(&url)
            .json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {}
            }))
            .send()
            .await
            .expect("list send");
        assert_eq!(list_resp.status(), StatusCode::OK);
        assert_eq!(
            list_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        assert!(list_resp.headers().get(header::CONTENT_ENCODING).is_none());
        let list_body: serde_json::Value = list_resp.json().await.expect("list json");
        let tools = list_body["result"]["tools"]
            .as_array()
            .expect("tools array");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "search_docs");

        let big_resp = client
            .post(&url)
            .json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "big_tool", "arguments": {}}
            }))
            .send()
            .await
            .expect("big send");
        assert_eq!(big_resp.status(), StatusCode::OK);

        let invalid_resp = client
            .post(&url)
            .json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "ping"
            }))
            .send()
            .await
            .expect("invalid send");
        assert_eq!(invalid_resp.status(), StatusCode::BAD_GATEWAY);

        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let logs = state
            .store
            .query_logs(
                &LogQuery {
                    source: Some("ai_pipe:sse-unwrap-prof".to_string()),
                    ..LogQuery::default()
                },
                20,
            )
            .expect("query logs");
        assert!(logs.entries.len() >= 3);
        assert!(
            logs.entries
                .iter()
                .any(|e| e.status == Some(200) && e.err_class == ErrorClass::None)
        );
        assert!(
            logs.entries
                .iter()
                .any(|e| e.status == Some(200) && e.err_class == ErrorClass::Truncated)
        );
        assert!(
            logs.entries
                .iter()
                .any(|e| e.status == Some(502) && e.err_class == ErrorClass::UpstreamError)
        );

        let _ = shutdown_tx.send(());
        upstream_handle.abort();
    }
}
