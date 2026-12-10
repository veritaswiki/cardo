use super::*;

fn test_runtime_state() -> RuntimeState {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = cardo_core::config::CardoConfig::default();
    let modules = cardo_modules::build_default_modules(&cfg, dir.path().to_path_buf())
        .expect("default modules");
    RuntimeState::new(cfg, modules).expect("runtime state")
}

#[test]
fn safe_utf8_prefix_and_header_extractors_handle_multibyte_and_malformed_inputs() {
    let s = "Aα中🚀B界";
    for max in 0..=(s.len() + 4) {
        let p = safe_utf8_prefix(s, max);
        assert!(p.len() <= max);
        assert!(s.starts_with(p));
    }
    assert_eq!(safe_utf8_prefix("", 0), "");
    assert_eq!(safe_utf8_prefix("🚀", 3), "");
    assert_eq!(safe_utf8_prefix("🚀", 4), "🚀");

    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_static("foo=bar; cardo_session=tok_123 ; other=1"),
    );
    assert_eq!(
        extract_cookie_value(&headers, SESSION_COOKIE_NAME).as_deref(),
        Some("tok_123")
    );
    assert_eq!(extract_cookie_value(&headers, "missing"), None);

    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("bEaReR secret_tok_99 "),
    );
    assert_eq!(
        extract_bearer_token(&headers).as_deref(),
        Some("secret_tok_99")
    );
}

#[test]
fn extract_bearer_token_rejects_duplicate_authorization_headers() {
    let mut headers = HeaderMap::new();
    headers.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer tok_first"),
    );
    assert_eq!(extract_bearer_token(&headers).as_deref(), Some("tok_first"));

    headers.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer tok_second"),
    );
    assert_eq!(extract_bearer_token(&headers), None);

    let mut mixed_headers = HeaderMap::new();
    mixed_headers.append(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
    mixed_headers.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer tok_second"),
    );
    assert_eq!(extract_bearer_token(&mixed_headers), None);
}

#[test]
fn extract_session_token_precedence_and_edge_cases() {
    let mut headers = HeaderMap::new();
    assert_eq!(extract_session_token(&headers), None);

    headers.append(
        header::COOKIE,
        HeaderValue::from_static("other=1; cardo_session="),
    );
    headers.append(
        header::COOKIE,
        HeaderValue::from_static("cardo_session=cookie_tok"),
    );
    assert_eq!(
        extract_session_token(&headers).as_deref(),
        Some("cookie_tok")
    );

    headers.insert("x-cardo-session", HeaderValue::from_static("  hdr_tok  "));
    assert_eq!(extract_session_token(&headers).as_deref(), Some("hdr_tok"));

    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer bearer_tok"),
    );
    assert_eq!(
        extract_session_token(&headers).as_deref(),
        Some("bearer_tok")
    );

    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer has space"),
    );
    assert_eq!(extract_bearer_token(&headers), None);
    assert_eq!(extract_session_token(&headers).as_deref(), Some("hdr_tok"));
}

#[test]
fn cookie_builders_and_append_set_cookie_prevent_attribute_injection() {
    let rt = test_runtime_state();
    let headers = HeaderMap::new();

    assert_eq!(
        build_session_cookie_header(&rt, &headers, "cardo_sid_12345", 3600),
        "cardo_session=cardo_sid_12345; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600"
    );
    assert_eq!(
        build_clear_session_cookie_header(&rt, &headers),
        "cardo_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
    );
    assert_eq!(
        build_oauth_state_cookie_header(&rt, &headers, "state_abc_123", 300),
        "cardo_oauth_state=state_abc_123; Path=/api/auth/oauth; HttpOnly; SameSite=Lax; Max-Age=300"
    );

    for malicious in [
        "tok; Path=/evil; SameSite=None",
        "tok\r\nSet-Cookie: evil=1",
        "tok\nSet-Cookie: evil=1",
        "tok with space",
        "tok\twith\ttab",
        "tok\x00null",
        "tok\"quoted",
        "tok,comma",
        "tok\\slash",
    ] {
        let session_cookie = build_session_cookie_header(&rt, &headers, malicious, 3600);
        assert_eq!(
            session_cookie,
            "cardo_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600"
        );

        let oauth_cookie = build_oauth_state_cookie_header(&rt, &headers, malicious, 300);
        assert_eq!(
            oauth_cookie,
            "cardo_oauth_state=; Path=/api/auth/oauth; HttpOnly; SameSite=Lax; Max-Age=300"
        );
    }

    let mut resp = StatusCode::OK.into_response();
    append_set_cookie(&mut resp, "");
    append_set_cookie(&mut resp, "cardo_session=abc\r\nX-Inject: 1");
    append_set_cookie(&mut resp, "cardo_session=abc\tbad");
    assert_eq!(resp.headers().get_all(header::SET_COOKIE).iter().count(), 0);

    let safe_cookie = build_session_cookie_header(&rt, &headers, "cardo_sid_ok", 60);
    append_set_cookie(&mut resp, &safe_cookie);
    assert_eq!(resp.headers().get_all(header::SET_COOKIE).iter().count(), 1);
}

#[test]
fn sanitize_host_header_accepts_valid_and_rejects_malicious_hosts() {
    for valid in [
        "cardo.example",
        "cardo.example:8443",
        "localhost:8080",
        "127.0.0.1:8443",
        "[::1]",
        "[::1]:8443",
        "[2001:db8::1]:443",
        "cardo.example:65535",
    ] {
        assert_eq!(sanitize_host_header(valid).as_deref(), Some(valid));
    }

    for invalid in [
        "",
        "   ",
        "evil.invalid/path",
        "evil.invalid\\path",
        "user@example.com",
        "evil.invalid?x=1",
        "evil.invalid#frag",
        "evil.invalid:0",
        "evil.invalid:65536",
        "evil.invalid:99999",
        "evil.invalid:abc",
        "evil.invalid:",
        "::1",
        "[::1]:0",
        "[not-ipv6]:443",
        "bad host",
        "evil.invalid\r\nX-Inject: 1",
        "-bad.example",
        "bad-.example",
        "bad..example",
        "bad.example.",
    ] {
        assert_eq!(
            sanitize_host_header(invalid),
            None,
            "expected None for {invalid:?}"
        );
    }

    let label63 = "a".repeat(63);
    let label64 = "a".repeat(64);
    assert_eq!(
        sanitize_host_header(&label63).as_deref(),
        Some(label63.as_str())
    );
    assert_eq!(sanitize_host_header(&label64), None);

    let host253 = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(host253.len(), 253);
    assert_eq!(
        sanitize_host_header(&host253).as_deref(),
        Some(host253.as_str())
    );

    let host254 = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(62)
    );
    assert_eq!(host254.len(), 254);
    assert_eq!(sanitize_host_header(&host254), None);
}

#[test]
fn build_resource_uri_and_resolve_public_base_url_harden_host_and_proto() {
    let rt = test_runtime_state();
    let expected_fallback_base = format!(
        "http://{}:{}",
        rt.config.server.bind_host, rt.config.server.port
    );

    let mut ok_headers = HeaderMap::new();
    ok_headers.insert(header::HOST, HeaderValue::from_static("cardo.example:8443"));
    ok_headers.insert("x-forwarded-proto", HeaderValue::from_static("HTTPS"));
    assert_eq!(
        build_resource_uri(&rt, &ok_headers, "/mcp"),
        "https://cardo.example:8443/mcp"
    );
    assert_eq!(
        resolve_public_base_url(&rt, &ok_headers),
        "https://cardo.example:8443"
    );

    let mut ipv6_headers = HeaderMap::new();
    ipv6_headers.insert(header::HOST, HeaderValue::from_static("[::1]:8443"));
    ipv6_headers.insert("x-forwarded-proto", HeaderValue::from_static("Http"));
    assert_eq!(
        build_resource_uri(&rt, &ipv6_headers, "/mcp"),
        "http://[::1]:8443/mcp"
    );
    assert_eq!(
        resolve_public_base_url(&rt, &ipv6_headers),
        "http://[::1]:8443"
    );

    for bad_proto in ["javascript", "ftp", "http, https"] {
        let mut bad_proto_headers = HeaderMap::new();
        bad_proto_headers.insert(header::HOST, HeaderValue::from_static("cardo.example"));
        bad_proto_headers.insert(
            "x-forwarded-proto",
            HeaderValue::from_str(bad_proto).expect("header value"),
        );
        assert_eq!(
            build_resource_uri(&rt, &bad_proto_headers, "/mcp"),
            "http://cardo.example/mcp"
        );
        assert_eq!(
            resolve_public_base_url(&rt, &bad_proto_headers),
            "http://cardo.example"
        );
        assert!(!should_set_secure_cookie(&rt, &bad_proto_headers));
    }

    assert!(HeaderValue::from_bytes(b"https\r\nX-Inject: 1").is_err());

    for bad_host in ["evil.invalid/path", "user@example.com", "evil.invalid?x=1"] {
        let mut bad_host_headers = HeaderMap::new();
        bad_host_headers.insert(
            header::HOST,
            HeaderValue::from_str(bad_host).expect("header value"),
        );
        bad_host_headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert_eq!(build_resource_uri(&rt, &bad_host_headers, "/mcp"), "/mcp");
        assert_eq!(
            resolve_public_base_url(&rt, &bad_host_headers),
            expected_fallback_base
        );
    }
}

#[test]
fn multi_hop_forwarded_proto_resolves_first_hop_for_urls_and_secure_cookie() {
    let rt = test_runtime_state();

    for forwarded in ["https, http", " , HTTPS , http "] {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("cardo.example"));
        headers.insert(
            "x-forwarded-proto",
            HeaderValue::from_str(forwarded).expect("header value"),
        );
        assert_eq!(
            build_resource_uri(&rt, &headers, "/mcp"),
            "https://cardo.example/mcp"
        );
        assert_eq!(
            resolve_public_base_url(&rt, &headers),
            "https://cardo.example"
        );
        assert!(should_set_secure_cookie(&rt, &headers));
        assert!(
            build_session_cookie_header(&rt, &headers, "cardo_sid_123", 3600).ends_with("; Secure")
        );
    }
}

#[tokio::test]
async fn jsonrpc_err_scrubs_secrets_and_handles_non_object_extra_data() {
    let rt = test_runtime_state();
    let secret = ["sk", "-", "jsonrpcsecret1234567890abcd"].concat();
    let resp = jsonrpc_err(
        &rt,
        StatusCode::BAD_REQUEST,
        Some(serde_json::json!(7)),
        -32602,
        ErrorClass::PolicyBlocked,
        format!("blocked call with {secret}"),
        Some(serde_json::json!(["not-an-object"])),
    );
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(resp.into_body(), 16 * 1024)
        .await
        .expect("body");
    let text = String::from_utf8(body.to_vec()).expect("utf8");
    assert!(!text.contains(&secret));
    let parsed: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(parsed["id"], 7);
    assert_eq!(parsed["error"]["code"], -32602);
    assert_eq!(parsed["error"]["data"]["err_class"], "policy_blocked");
}

#[tokio::test]
async fn read_body_bounded_rejects_oversized_content_length_and_streaming_body() {
    let rt = test_runtime_state();
    let max_body = rt.config.server.max_request_body_bytes.max(1024);

    let mut oversized_hdr = HeaderMap::new();
    oversized_hdr.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&(max_body + 1).to_string()).expect("cl"),
    );
    let err_hdr = read_body_bounded(&rt, &oversized_hdr, Body::from("tiny"))
        .await
        .expect_err("oversized content-length should fail");
    assert_eq!(err_hdr.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let empty_hdr = HeaderMap::new();
    let oversized_vec = vec![b'x'; max_body + 1];
    let err_stream = read_body_bounded(&rt, &empty_hdr, Body::from(oversized_vec))
        .await
        .expect_err("oversized streaming body should fail");
    assert_eq!(err_stream.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let ok_bytes = read_body_bounded(&rt, &empty_hdr, Body::from("hello"))
        .await
        .expect("small body should pass");
    assert_eq!(ok_bytes, Bytes::from_static(b"hello"));
}

#[test]
fn overloaded_503_sets_retry_after_header() {
    let rt = test_runtime_state();
    let resp = overloaded_503_response(&rt);
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        resp.headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
}
