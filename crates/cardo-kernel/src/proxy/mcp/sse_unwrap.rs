use axum::Json;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};

pub fn unwrap_sse_json_frame(raw: &[u8]) -> Option<serde_json::Value> {
    let text = std::str::from_utf8(raw).ok()?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(payload) = trimmed.strip_prefix("data:") {
            let candidate = payload.trim();
            if candidate.is_empty() || candidate == "[DONE]" {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(candidate) {
                return Some(val);
            }
        }
    }
    None
}

/// Strips any upstream `Content-Type` (e.g., `text/event-stream`) and builds a
/// `application/json` response from an unwrapped SSE JSON payload.
pub fn build_unwrapped_sse_json_response(
    status: StatusCode,
    mut out_headers: HeaderMap,
    unwrapped: serde_json::Value,
) -> Response {
    out_headers.remove(header::CONTENT_TYPE);
    (status, out_headers, Json(unwrapped)).into_response()
}
