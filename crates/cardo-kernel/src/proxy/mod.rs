pub mod mcp;
mod models;

pub use crate::http_util::{auth_error_response, build_resource_uri, headers_to_btreemap};
pub use mcp::{handle_mcp_proxy, rewrite_sse_frame};
pub use models::{handle_v1_model_proxy, handle_v1_models};

use crate::http_util::{PulseParams, api_err, emit_workspace_pulse, extract_bearer_token};
use crate::state::{ActiveStreamGuard, KernelState, RuntimeState};
use crate::tenant::OperatorTokenEntry;
use axum::body::Body;
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use bytes::Bytes;
use cardo_core::config::{OutboundLane, classify_outbound_lane};
use cardo_core::model::{ErrorClass, Severity, StreamKind};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

pub(super) const MAX_NON_STREAM_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub(super) const SSE_CHANNEL_CAPACITY: usize = 32;
pub const MAX_SSE_FRAME_BUFFER_BYTES: usize = 2 * 1024 * 1024;

pub(super) const DROP_REQUEST_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "x-cardo-session",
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

#[derive(Clone, Copy)]
pub(super) enum PatScopeKind {
    Mcp,
    Models,
}

pub(super) fn authenticate_operator_pat(
    state: &KernelState,
    rt: &RuntimeState,
    headers: &HeaderMap,
    path: &str,
    scope_kind: PatScopeKind,
) -> std::result::Result<Option<OperatorTokenEntry>, Response> {
    let Some(token) = extract_bearer_token(headers) else {
        return Ok(None);
    };
    if !token.starts_with("cardo_pat_") {
        return Ok(None);
    }

    let table = state.operator_tokens.load();
    let Some(entry) = table.resolve_pat(&token).cloned() else {
        return Err(api_err(
            rt,
            StatusCode::UNAUTHORIZED,
            "invalid_api_token",
            ErrorClass::AuthDenied,
            "operator API token is invalid, expired, or revoked",
        ));
    };

    let scope_ok = match scope_kind {
        PatScopeKind::Mcp => entry.permits_mcp(),
        PatScopeKind::Models => entry.permits_models(),
    };
    if !scope_ok {
        return Err(api_err(
            rt,
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            ErrorClass::AuthDenied,
            "API token lacks required scope for this endpoint",
        ));
    }

    if !entry.permits_route(path) {
        return Err(api_err(
            rt,
            StatusCode::FORBIDDEN,
            "route_not_allowed",
            ErrorClass::AuthDenied,
            "API token is not permitted on this route",
        ));
    }

    Ok(Some(entry))
}

pub(super) fn select_upstream_client<'a>(
    rt: &'a RuntimeState,
    target_url: &str,
    disable_keepalive: bool,
) -> (&'a reqwest::Client, OutboundLane) {
    let lane = classify_outbound_lane(target_url, &rt.config.outbound);
    (rt.outbound_clients.select(lane, disable_keepalive), lane)
}

#[inline]
pub(super) fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

#[inline]
pub(super) fn starts_with_ascii_ci(haystack: &str, prefix_lower: &str) -> bool {
    haystack
        .as_bytes()
        .get(..prefix_lower.len())
        .is_some_and(|w| w.eq_ignore_ascii_case(prefix_lower.as_bytes()))
}

pub(super) fn collect_connection_hop_headers(headers: &HeaderMap) -> BTreeSet<String> {
    let mut hops = BTreeSet::new();
    for val in headers.get_all(header::CONNECTION) {
        if let Ok(text) = val.to_str() {
            for token in text.split(',') {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    hops.insert(trimmed.to_ascii_lowercase());
                }
            }
        }
    }
    hops
}

pub(super) fn copy_safe_response_headers(src: &HeaderMap) -> HeaderMap {
    let dynamic_hops = collect_connection_hop_headers(src);
    let mut out = HeaderMap::with_capacity(src.len());
    for (name, val) in src {
        let name_str = name.as_str();
        if DROP_RESPONSE_HEADERS.contains(&name_str) || dynamic_hops.contains(name_str) {
            continue;
        }
        out.append(name.clone(), val.clone());
    }
    out
}

pub(super) enum BodyReadError {
    Timeout,
    ReadFailed,
}

async fn read_reqwest_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> anyhow::Result<Vec<u8>> {
    if resp.content_length().is_some_and(|n| n > max_bytes as u64) {
        anyhow::bail!("upstream response content-length exceeded max limit");
    }
    let hint = resp
        .content_length()
        .map(|n| (n as usize).min(max_bytes).min(1024 * 1024))
        .unwrap_or(0);
    let mut out = Vec::with_capacity(hint);
    while let Some(chunk) = resp.chunk().await? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            anyhow::bail!("upstream response exceeded max limit");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub(super) async fn read_non_stream_body_with_timeout(
    resp: reqwest::Response,
    timeout: Duration,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, BodyReadError> {
    match tokio::time::timeout(timeout, read_reqwest_body_bounded(resp, max_bytes)).await {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(_)) => Err(BodyReadError::ReadFailed),
        Err(_) => Err(BodyReadError::Timeout),
    }
}

pub(super) enum SseMode {
    Passthrough,
    McpRewrite {
        rt: Arc<RuntimeState>,
        profile_id: String,
    },
}

pub(super) struct SseStreamSpec {
    pub state: Arc<KernelState>,
    pub stream_guard: ActiveStreamGuard,
    pub upstream_resp: reqwest::Response,
    pub status: StatusCode,
    pub out_headers: HeaderMap,
    pub req_id: String,
    pub source: String,
    pub endpoint_id: Option<String>,
    pub workspace_id: Option<String>,
    pub used_token_id: Option<String>,
    pub summary_prefix: String,
    pub started: Instant,
    pub ttft_ms: u64,
    pub mode: SseMode,
    pub force_sse_headers: bool,
}

pub(super) fn stream_sse_response(spec: SseStreamSpec) -> Response {
    let mut out_headers = spec.out_headers;
    if spec.force_sse_headers {
        out_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        out_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        out_headers.insert(
            HeaderName::from_static("x-accel-buffering"),
            HeaderValue::from_static("no"),
        );
    }

    let (tx, rx) =
        mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(SSE_CHANNEL_CAPACITY);
    let status = spec.status;

    tokio::spawn(async move {
        let _active_guard = spec.stream_guard;
        let mut shutdown_rx = spec.state.subscribe_shutdown();
        let mut resp = spec.upstream_resp;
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
                            Ok(Some(chunk)) => match &spec.mode {
                                SseMode::Passthrough => {
                                    total_bytes = total_bytes.saturating_add(chunk.len() as u64);
                                    if tx.send(Ok(chunk)).await.is_err() {
                                        client_disconnected = true;
                                        break;
                                    }
                                }
                                SseMode::McpRewrite { rt, profile_id } => {
                                    if buffer.len().saturating_add(chunk.len())
                                        > MAX_SSE_FRAME_BUFFER_BYTES
                                    {
                                        buffer.clear();
                                        upstream_stream_err = true;
                                        break;
                                    }
                                    buffer.extend_from_slice(&chunk);
                                    while let Some((frame_end, delim_len)) = mcp::find_sse_frame_end(&buffer) {
                                        let frame_bytes: Vec<u8> = buffer.drain(..frame_end + delim_len).collect();
                                        let raw_frame = String::from_utf8_lossy(&frame_bytes);
                                        let (rewritten, truncated) = rewrite_sse_frame(rt, profile_id, &raw_frame);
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
                            },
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

        if !client_disconnected
            && !upstream_stream_err
            && !buffer.is_empty()
            && let SseMode::McpRewrite {
                ref rt,
                ref profile_id,
            } = spec.mode
        {
            let tail = String::from_utf8_lossy(&buffer);
            let (rewritten, truncated) = rewrite_sse_frame(rt, profile_id, &tail);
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
        let err_suffix = if upstream_stream_err {
            " [mid-stream error]"
        } else {
            ""
        };
        let summary = format!("{}{err_suffix} -> {}", spec.summary_prefix, status.as_u16());
        emit_workspace_pulse(
            &spec.state,
            spec.workspace_id,
            spec.used_token_id,
            PulseParams {
                req_id: Some(spec.req_id),
                source: spec.source,
                endpoint_id: spec.endpoint_id,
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
                ttft_ms: Some(spec.ttft_ms),
                total_ms: Some(spec.started.elapsed().as_millis() as u64),
                bytes: Some(total_bytes),
                summary: &summary,
            },
        );
    });

    let body = Body::from_stream(ReceiverStream::new(rx));
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = out_headers;
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drop_request_headers_blocks_cardo_session_token() {
        assert!(DROP_REQUEST_HEADERS.contains(&"x-cardo-session"));
        assert!(DROP_REQUEST_HEADERS.contains(&"authorization"));
        assert!(DROP_REQUEST_HEADERS.contains(&"cookie"));
    }

    #[test]
    fn collect_connection_hop_headers_normalizes_multiline_values() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::CONNECTION,
            HeaderValue::from_static(" X-Internal-Hop , , Keep-Alive "),
        );
        headers.append(
            header::CONNECTION,
            HeaderValue::from_static("X-Proxy-Trace, x-internal-hop"),
        );

        let hops = collect_connection_hop_headers(&headers);
        let expected = BTreeSet::from([
            "keep-alive".to_string(),
            "x-internal-hop".to_string(),
            "x-proxy-trace".to_string(),
        ]);
        assert_eq!(hops, expected);
    }

    #[test]
    fn copy_safe_response_headers_strips_static_set_cookie_and_dynamic_hops() {
        let mut src = HeaderMap::new();
        src.insert(
            header::CONNECTION,
            HeaderValue::from_static("x-internal-hop, keep-alive"),
        );
        src.insert(
            HeaderName::from_static("keep-alive"),
            HeaderValue::from_static("timeout=5"),
        );
        src.insert(
            HeaderName::from_static("x-internal-hop"),
            HeaderValue::from_static("secret-hop"),
        );
        src.insert(
            header::SET_COOKIE,
            HeaderValue::from_static("sid=abc; HttpOnly"),
        );
        src.insert(
            HeaderName::from_static("x-request-id"),
            HeaderValue::from_static("req-123"),
        );
        src.insert(
            HeaderName::from_static("mcp-session-id"),
            HeaderValue::from_static("mcp-456"),
        );

        let filtered = copy_safe_response_headers(&src);
        assert!(!filtered.contains_key(header::CONNECTION));
        assert!(!filtered.contains_key("keep-alive"));
        assert!(!filtered.contains_key("x-internal-hop"));
        assert!(!filtered.contains_key(header::SET_COOKIE));
        assert_eq!(
            filtered.get("x-request-id"),
            Some(&HeaderValue::from_static("req-123"))
        );
        assert_eq!(
            filtered.get("mcp-session-id"),
            Some(&HeaderValue::from_static("mcp-456"))
        );
    }
}
