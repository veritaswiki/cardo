//! Shared HTTP helpers for `cardo-kernel` (`api/` and `proxy/`):
//! - Mandatory `vault_ref` + built-in redaction on **100%** of HTTP & JSON-RPC error responses
//! - Canonical `emit_gateway_pulse` helper replacing repeated `StreamEvent` literals
//! - Dynamic `server.max_request_body_bytes` bounded request body reader
//! - Shared admin auth & OAuth `WWW-Authenticate` response helpers

use crate::state::{KernelState, RuntimeState};
use axum::Json;
use axum::body::{Body, Bytes};
use axum::http::header::HeaderValue;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use cardo_core::model::{ApiEnvelope, ErrorClass, Severity, StreamEvent, StreamKind};
use cardo_core::module::{AuthError, AuthPrincipal, AuthRequest, AuthScheme};
use cardo_core::redact::redact_text;
use chrono::Utc;
use std::collections::BTreeMap;

/// Scrubs text through BOTH the live `VaultRefSlot` (applying `vault.extra_redact_patterns`)
/// and built-in `cardo_core::redact::redact_text`.
pub fn scrub_text(rt: &RuntimeState, input: &str) -> String {
    let custom = rt.modules.vault_ref().redact_text(input);
    redact_text(&custom)
}

/// Emits a standardized `ApiEnvelope` error response whose `message` is ALWAYS
/// scrubbed through `rt.modules.vault_ref().redact_text(...)` + `redact_text(...)`.
pub fn api_err(
    rt: &RuntimeState,
    status: StatusCode,
    code: &str,
    err_class: ErrorClass,
    message: impl AsRef<str>,
) -> Response {
    let clean = scrub_text(rt, message.as_ref());
    (
        status,
        Json(ApiEnvelope::<serde_json::Value>::err(
            code, err_class, clean,
        )),
    )
        .into_response()
}

/// Emits a standardized JSON-RPC 2.0 error response whose `message` is ALWAYS
/// scrubbed through `rt.modules.vault_ref().redact_text(...)` + `redact_text(...)`.
pub fn jsonrpc_err(
    rt: &RuntimeState,
    status: StatusCode,
    id: Option<serde_json::Value>,
    code: i64,
    err_class: ErrorClass,
    message: impl AsRef<str>,
    extra_data: Option<serde_json::Value>,
) -> Response {
    let clean = scrub_text(rt, message.as_ref());
    let mut data = match extra_data {
        Some(serde_json::Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    data.insert(
        "err_class".to_string(),
        serde_json::Value::String(err_class.as_str().to_string()),
    );
    let mut payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(serde_json::Value::Null),
        "error": {
            "code": code,
            "message": clean,
            "data": serde_json::Value::Object(data),
        }
    });
    rt.modules.vault_ref().redact_json(&mut payload);
    (status, Json(payload)).into_response()
}

/// Parameters for `emit_gateway_pulse`.
pub struct PulseParams<'a> {
    pub req_id: Option<String>,
    pub source: String,
    pub endpoint_id: Option<String>,
    pub kind: StreamKind,
    pub severity: Severity,
    pub status: Option<u16>,
    pub err_class: ErrorClass,
    pub ttft_ms: Option<u64>,
    pub total_ms: Option<u64>,
    pub bytes: Option<u64>,
    pub summary: &'a str,
}

/// Emits a non-blocking Yang -> Yin `StreamEvent` pulse onto `KernelState::pulse_tx`.
pub fn emit_gateway_pulse(state: &KernelState, params: PulseParams<'_>) {
    state.emit_pulse(StreamEvent {
        ts: Utc::now(),
        req_id: params
            .req_id
            .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string()),
        source: params.source,
        endpoint_id: params.endpoint_id,
        kind: params.kind,
        severity: params.severity,
        status: params.status,
        err_class: params.err_class,
        ttft_ms: params.ttft_ms,
        total_ms: params.total_ms,
        bytes: params.bytes,
        redacted_summary: params.summary.to_string(),
    });
}

/// Returns a standardized `503 Service Unavailable` response with `Retry-After: 1`
/// when the bounded Yang-plane inflight stream semaphore is saturated.
pub fn overloaded_503_response(rt: &RuntimeState) -> Response {
    let mut resp = api_err(
        rt,
        StatusCode::SERVICE_UNAVAILABLE,
        "overloaded",
        ErrorClass::RateLimited,
        "server inflight stream limit reached; retry shortly",
    );
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    resp
}

/// Converts an Axum `HeaderMap` into a lowercase `BTreeMap<String, String>`.
/// `http::HeaderName::as_str()` is already guaranteed lowercase ASCII.
pub fn headers_to_btreemap(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in headers {
        if let Ok(s) = v.to_str() {
            map.insert(k.as_str().to_owned(), s.to_owned());
        }
    }
    map
}

/// Builds the RFC 8707 canonical resource URI for authentication & `WWW-Authenticate`.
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

/// Formats an `AuthError` into a redacted HTTP error response preserving `WWW-Authenticate`.
pub fn auth_error_response(rt: &RuntimeState, err: &AuthError) -> Response {
    let status = StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::UNAUTHORIZED);
    let mut resp = api_err(
        rt,
        status,
        "auth_denied",
        ErrorClass::AuthDenied,
        err.to_string(),
    );
    if let Some(www) = err.www_authenticate()
        && let Ok(hv) = HeaderValue::from_str(www)
    {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
    }
    resp
}

pub fn has_admin_auth_configured(rt: &RuntimeState) -> bool {
    rt.config.identity.admin_bearer_token.is_some()
        || rt.config.identity.admin_session_secret.is_some()
}

/// Enforces admin authentication on `/api/*` and `/cardo/mcp` whenever configured.
pub async fn require_admin_auth(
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
            let summary = format!("{method} {path} admin auth denied");
            emit_gateway_pulse(
                state,
                PulseParams {
                    req_id: None,
                    source: "admin_api".to_string(),
                    endpoint_id: None,
                    kind: StreamKind::AuditEvent,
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

/// Reads an HTTP request body dynamically capped by the live hot-reloaded
/// `rt.config.server.max_request_body_bytes` (minimum 1024 bytes).
pub async fn read_body_bounded(
    rt: &RuntimeState,
    headers: &HeaderMap,
    body: Body,
) -> std::result::Result<Bytes, Response> {
    let max_body = rt.config.server.max_request_body_bytes.max(1024);
    if let Some(len) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && len > max_body
    {
        return Err(api_err(
            rt,
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            ErrorClass::PolicyBlocked,
            "request body exceeds max_request_body_bytes",
        ));
    }
    axum::body::to_bytes(body, max_body).await.map_err(|_| {
        api_err(
            rt,
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            ErrorClass::PolicyBlocked,
            "request body exceeds max_request_body_bytes",
        )
    })
}
