mod auth;
mod cookies;
mod host;
#[cfg(test)]
mod tests;

pub use auth::*;
pub use cookies::*;
pub use host::*;

use crate::state::{KernelState, RuntimeState};
use axum::Json;
use axum::body::{Body, Bytes};
use axum::http::header::HeaderValue;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use cardo_core::model::{ApiEnvelope, ErrorClass, Severity, StreamEvent, StreamKind};
use cardo_core::module::AuthError;
use cardo_core::redact::redact_text;
use chrono::Utc;

pub fn scrub_text(rt: &RuntimeState, input: &str) -> String {
    let custom = rt.modules.vault_ref().redact_text(input);
    redact_text(&custom)
}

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

pub fn emit_gateway_pulse(state: &KernelState, params: PulseParams<'_>) {
    emit_workspace_pulse(state, None, None, params);
}

pub fn emit_workspace_pulse(
    state: &KernelState,
    workspace_id: Option<String>,
    used_token_id: Option<String>,
    params: PulseParams<'_>,
) {
    state.emit_pulse_for_workspace(
        StreamEvent {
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
        },
        workspace_id,
        used_token_id,
    );
}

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

pub fn safe_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    s.get(..end).unwrap_or("")
}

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
