use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::routing::post;
use bytes::Bytes;
use cardo_core::config::CardoConfig;
use cardo_core::model::{ErrorClass, LogQuery, Severity};
use cardo_core::module::AuthScheme;
use cardo_kernel::proxy::MAX_SSE_FRAME_BUFFER_BYTES;
use cardo_kernel::proxy::mcp::{
    build_unwrapped_sse_json_response, principal_satisfies_profile_scopes, unwrap_sse_json_frame,
};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

#[test]
fn property_unwrap_sse_json_always_strips_sse_content_type_and_returns_application_json() {
    let mut rng = SplitMix64(0x55E0_BEEF_2026_1206);
    let sse_headers = [
        "text/event-stream",
        "text/event-stream; charset=utf-8",
        "TEXT/EVENT-STREAM",
    ];

    for i in 0..1_200usize {
        let id = rng.next() % 100_000;
        let sse_body = format!(
            ": keepalive\nevent: message\ndata: \ndata: [DONE]\ndata: {{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"ok\":true}}}}\n\n"
        );
        let val = unwrap_sse_json_frame(sse_body.as_bytes())
            .unwrap_or_else(|| panic!("case {i}: expected valid JSON frame"));
        assert_eq!(val["id"], id);

        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(sse_headers[i % sse_headers.len()]),
        );
        headers.insert("mcp-session-id", HeaderValue::from_static("sess-123"));

        let resp = build_unwrapped_sse_json_response(StatusCode::OK, headers, val);
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json"),
            "case {i}: unwrapped SSE response must set application/json"
        );
        assert_eq!(
            resp.headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok()),
            Some("sess-123")
        );
    }
}

#[test]
fn property_principal_satisfies_profile_scopes_strict_fail_closed_over_1200_cases() {
    let mut rng = SplitMix64(0xA11C_E5C0_9202_6126);
    let schemes = [
        AuthScheme::OAuth21,
        AuthScheme::StaticBearer,
        AuthScheme::AmpJwt,
    ];
    let scope_pool = [
        "nmem:read",
        "nmem:write",
        "memory:read",
        "memory:write",
        "patch:submit",
    ];

    for i in 0..1_200usize {
        let scheme = schemes[i % schemes.len()];
        let req_count = (rng.next() as usize) % 3 + 1;
        let required: Vec<String> = (0..req_count)
            .map(|k| scope_pool[((rng.next() as usize) + k) % scope_pool.len()].to_string())
            .collect();

        let held_count = (rng.next() as usize) % 4;
        let held: Vec<String> = (0..held_count)
            .map(|k| {
                if rng.next().is_multiple_of(11) {
                    "*".to_string()
                } else {
                    scope_pool[((rng.next() as usize) + k) % scope_pool.len()].to_string()
                }
            })
            .collect();

        let got = principal_satisfies_profile_scopes(scheme, &held, &required);
        let expected = required.is_empty()
            || (scheme == AuthScheme::AmpJwt && held.is_empty())
            || required
                .iter()
                .all(|req| held.iter().any(|h| h == "*" || h == req));
        assert_eq!(
            got, expected,
            "case {i}: scheme={scheme:?} held={held:?} req={required:?}"
        );
    }
}

#[tokio::test]
async fn sse_mcp_rewrite_caps_oversized_delimiterless_stream_and_releases_guard() {
    let app = Router::new().route(
        "/mcp",
        post(|| async move {
            let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(8);
            tokio::spawn(async move {
                let chunk_size = 64 * 1024;
                let total_chunks = (MAX_SSE_FRAME_BUFFER_BYTES / chunk_size) + 8;
                let mut first = Vec::with_capacity(chunk_size);
                first.extend_from_slice(b"data: ");
                first.resize(chunk_size, b'x');
                if tx.send(Ok(Bytes::from(first))).await.is_err() {
                    return;
                }
                let filler = Bytes::from(vec![b'x'; chunk_size]);
                for _ in 1..total_chunks {
                    if tx.send(Ok(filler.clone())).await.is_err() {
                        break;
                    }
                }
            });
            let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream"),
            );
            resp
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let upstream_addr = listener.local_addr().expect("mock addr");
    let upstream_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = tempfile::tempdir().expect("tempdir");
    let yaml = format!(
        r#"
server:
  data_dir: "{data_dir}"
ai_pipe:
  upstreams:
    - id: "mock-sse-oom"
      url: "http://{upstream_addr}/mcp"
      auth_mode: "none"
  mcp_profiles:
    - id: "sse-oom-prof"
      path: "/mcp/sse-oom"
      upstream_id: "mock-sse-oom"
      auth_scheme: "anonymous"
      read_only: true
      unwrap_sse_json: false
"#,
        data_dir = tmp.path().display(),
        upstream_addr = upstream_addr
    );
    let cfg = CardoConfig::load_from_yaml_str(&yaml).expect("valid config");
    let (addr, state, shutdown_tx) = cardo_kernel::spawn_test_server(cfg, None, None)
        .await
        .expect("spawn server");

    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("reqwest client");
    let resp = client
        .post(format!("http://{addr}/mcp/sse-oom"))
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }))
        .send()
        .await
        .expect("send mcp request");
    assert_eq!(resp.status(), StatusCode::OK);

    let body_bytes = tokio::time::timeout(Duration::from_secs(5), resp.bytes())
        .await
        .expect("oversized SSE stream must terminate promptly")
        .expect("read terminated SSE body");
    assert!(
        body_bytes.is_empty(),
        "overflowed SSE buffer must not flush corrupt partial bytes"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while state.active_stream_count() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(state.active_stream_count(), 0);

    let log_query = LogQuery {
        source: Some("ai_pipe:sse-oom-prof".to_string()),
        ..LogQuery::default()
    };
    let log_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut logs = state.store.query_logs(&log_query, 20).expect("query logs");
    while !logs
        .entries
        .iter()
        .any(|e| e.severity == Severity::Critical && e.err_class == ErrorClass::UpstreamError)
        && tokio::time::Instant::now() < log_deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
        logs = state.store.query_logs(&log_query, 20).expect("query logs");
    }
    assert!(
        logs.entries
            .iter()
            .any(|e| e.severity == Severity::Critical && e.err_class == ErrorClass::UpstreamError),
        "expected Critical UpstreamError GatewayPulse, got {:?}",
        logs.entries
    );

    let _ = shutdown_tx.send(());
    upstream_handle.abort();
}
