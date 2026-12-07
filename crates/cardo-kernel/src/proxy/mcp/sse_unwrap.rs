use axum::Json;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};

fn is_jsonrpc_response_frame(val: &serde_json::Value) -> bool {
    val.as_object().is_some_and(|obj| {
        obj.contains_key("result")
            || obj.contains_key("error")
            || obj.get("id").is_some_and(|id| match id {
                serde_json::Value::Null => false,
                serde_json::Value::String(s) => !s.is_empty(),
                _ => true,
            })
    })
}

fn record_parsed_frame(
    val: serde_json::Value,
    response_frame: &mut Option<serde_json::Value>,
    last_valid_frame: &mut Option<serde_json::Value>,
) {
    if is_jsonrpc_response_frame(&val) {
        *response_frame = Some(val);
    } else {
        *last_valid_frame = Some(val);
    }
}

fn parse_sse_event_block(
    data_lines: &[&str],
    response_frame: &mut Option<serde_json::Value>,
    last_valid_frame: &mut Option<serde_json::Value>,
) {
    if data_lines.is_empty() {
        return;
    }
    let joined = data_lines.join("\n");
    let candidate = joined.trim();
    if candidate.is_empty() || candidate == "[DONE]" {
        return;
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(candidate) {
        record_parsed_frame(val, response_frame, last_valid_frame);
        return;
    }
    for line in data_lines {
        let item = line.trim();
        if item.is_empty() || item == "[DONE]" {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(item) {
            record_parsed_frame(val, response_frame, last_valid_frame);
        }
    }
}

pub fn unwrap_sse_json_frame(raw: &[u8]) -> Option<serde_json::Value> {
    let text = std::str::from_utf8(raw).ok()?;
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut data_lines: Vec<&str> = Vec::new();
    let mut response_frame: Option<serde_json::Value> = None;
    let mut last_valid_frame: Option<serde_json::Value> = None;

    for line in normalized.split('\n') {
        if line.is_empty() {
            parse_sse_event_block(&data_lines, &mut response_frame, &mut last_valid_frame);
            data_lines.clear();
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }

    parse_sse_event_block(&data_lines, &mut response_frame, &mut last_valid_frame);
    response_frame.or(last_valid_frame)
}

pub fn build_unwrapped_sse_json_response(
    status: StatusCode,
    mut out_headers: HeaderMap,
    unwrapped: serde_json::Value,
) -> Response {
    out_headers.remove(header::CONTENT_TYPE);
    out_headers.remove(header::CONTENT_LENGTH);
    out_headers.remove(header::CONTENT_ENCODING);
    out_headers.remove(header::TRANSFER_ENCODING);
    (status, out_headers, Json(unwrapped)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::{HeaderName, HeaderValue};

    #[test]
    fn unwrap_sse_json_frame_joins_multiline_data_lf_and_crlf() {
        let lf = b"event: message\ndata: {\ndata:   \"jsonrpc\": \"2.0\",\ndata:   \"id\": 1,\ndata:   \"result\": {\"ok\": true}\ndata: }\n\n";
        let expected = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"ok": true}
        });
        assert_eq!(unwrap_sse_json_frame(lf), Some(expected.clone()));

        let crlf = b"event: message\r\ndata: {\r\ndata:   \"jsonrpc\": \"2.0\",\r\ndata:   \"id\": 1,\r\ndata:   \"result\": {\"ok\": true}\r\ndata: }\r\n\r\n";
        assert_eq!(unwrap_sse_json_frame(crlf), Some(expected));
    }

    #[test]
    fn unwrap_sse_json_frame_prefers_jsonrpc_response_over_notification() {
        let raw = concat!(
            "event: message\n",
            "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":42}}\n\n",
            "event: message\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"tools\":[{\"name\":\"read_item\"}]}}\n\n",
            "data: [DONE]\n\n"
        );
        let parsed = unwrap_sse_json_frame(raw.as_bytes());
        assert_eq!(
            parsed,
            Some(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 9,
                "result": {"tools": [{"name": "read_item"}]}
            }))
        );

        let only_notification = b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}\n\n";
        assert_eq!(
            unwrap_sse_json_frame(only_notification),
            Some(serde_json::json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {"progress": 1}
            }))
        );
    }

    #[test]
    fn unwrap_sse_json_frame_returns_none_for_done_or_invalid_json() {
        assert_eq!(unwrap_sse_json_frame(b"data: [DONE]\n\n"), None);
        assert_eq!(unwrap_sse_json_frame(b"data: not-valid-json\n\n"), None);
        assert_eq!(unwrap_sse_json_frame(b"data:   \n\n"), None);
        assert_eq!(unwrap_sse_json_frame(b""), None);
    }

    #[test]
    fn build_unwrapped_sse_json_response_strips_stale_framing_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("999"));
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        headers.insert(
            HeaderName::from_static("mcp-session-id"),
            HeaderValue::from_static("sess-42"),
        );

        let resp = build_unwrapped_sse_json_response(
            StatusCode::OK,
            headers,
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": {}}),
        );

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        assert!(resp.headers().get(header::CONTENT_LENGTH).is_none());
        assert!(resp.headers().get(header::CONTENT_ENCODING).is_none());
        assert!(resp.headers().get(header::TRANSFER_ENCODING).is_none());
        assert_eq!(
            resp.headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok()),
            Some("sess-42")
        );
    }
}
