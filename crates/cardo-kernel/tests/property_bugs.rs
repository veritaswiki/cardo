use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use cardo_core::module::AuthScheme;
use cardo_kernel::proxy::mcp::{
    build_unwrapped_sse_json_response, principal_satisfies_profile_scopes, unwrap_sse_json_frame,
};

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
