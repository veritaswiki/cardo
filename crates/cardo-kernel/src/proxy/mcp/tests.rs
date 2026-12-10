use super::headers::{apply_injected_headers, build_upstream_url, filter_incoming_headers};
use super::principal_satisfies_profile_scopes;
use super::sse::find_sse_frame_end;
use axum::http::HeaderMap;
use axum::http::header::{HeaderName, HeaderValue};
use cardo_core::module::AuthScheme;
use std::collections::BTreeMap;

fn s(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_string()).collect()
}

#[test]
fn build_upstream_url_handles_query_variants() {
    assert_eq!(
        build_upstream_url("https://mcp.example.test/v1", None),
        "https://mcp.example.test/v1"
    );
    assert_eq!(
        build_upstream_url("https://mcp.example.test/v1", Some("")),
        "https://mcp.example.test/v1"
    );
    assert_eq!(
        build_upstream_url("https://mcp.example.test/v1", Some("a=1")),
        "https://mcp.example.test/v1?a=1"
    );
    assert_eq!(
        build_upstream_url("https://mcp.example.test/v1?existing=1", Some("a=2")),
        "https://mcp.example.test/v1?existing=1&a=2"
    );
    assert_eq!(
        build_upstream_url("https://mcp.example.test/v1", Some("a=1&b=2&c=3")),
        "https://mcp.example.test/v1?a=1&b=2&c=3"
    );
    assert_eq!(
        build_upstream_url("https://mcp.example.test/v1?x=0", Some("a=1&b=2")),
        "https://mcp.example.test/v1?x=0&a=1&b=2"
    );
}

#[test]
fn find_sse_frame_end_handles_boundaries_and_precedence() {
    assert_eq!(find_sse_frame_end(b""), None);
    assert_eq!(find_sse_frame_end(b"\n"), None);
    assert_eq!(find_sse_frame_end(b"\r"), None);
    assert_eq!(find_sse_frame_end(b"\r\n"), None);
    assert_eq!(find_sse_frame_end(b"\r\n\r"), None);
    assert_eq!(find_sse_frame_end(b"abc"), None);
    assert_eq!(find_sse_frame_end(b"data: {}\n"), None);
    assert_eq!(find_sse_frame_end(b"data: {}\r\n"), None);
    assert_eq!(find_sse_frame_end(b"data: {}\r\n\r"), None);

    assert_eq!(find_sse_frame_end(b"\n\n"), Some((0, 2)));
    assert_eq!(find_sse_frame_end(b"\r\n\r\n"), Some((0, 4)));
    assert_eq!(find_sse_frame_end(b"data: {}\n\n"), Some((8, 2)));
    assert_eq!(find_sse_frame_end(b"data: {}\r\n\r\n"), Some((8, 4)));
    assert_eq!(find_sse_frame_end(b"data: {}\r\n\n"), Some((9, 2)));

    assert_eq!(find_sse_frame_end(b"a\n\nb\r\n\r\n"), Some((1, 2)));
    assert_eq!(find_sse_frame_end(b"a\r\n\r\nb\n\n"), Some((1, 4)));
}

#[test]
fn principal_satisfies_profile_scopes_enforces_scheme_rules() {
    let schemes = [
        AuthScheme::AmpJwt,
        AuthScheme::OAuth21,
        AuthScheme::StaticBearer,
    ];

    for scheme in schemes {
        assert!(principal_satisfies_profile_scopes(scheme, &[], &[]));
        assert!(principal_satisfies_profile_scopes(
            scheme,
            &s(&["*"]),
            &s(&["mcp:read", "mcp:write"])
        ));
        assert!(principal_satisfies_profile_scopes(
            scheme,
            &s(&["mcp:read", "mcp:write", "extra"]),
            &s(&["mcp:read", "mcp:write"])
        ));
        assert!(!principal_satisfies_profile_scopes(
            scheme,
            &s(&["mcp:read"]),
            &s(&["mcp:read", "mcp:write"])
        ));
    }

    assert!(principal_satisfies_profile_scopes(
        AuthScheme::AmpJwt,
        &[],
        &s(&["mcp:read"])
    ));
    assert!(!principal_satisfies_profile_scopes(
        AuthScheme::OAuth21,
        &[],
        &s(&["mcp:read"])
    ));
    assert!(!principal_satisfies_profile_scopes(
        AuthScheme::StaticBearer,
        &[],
        &s(&["mcp:read"])
    ));
}

#[test]
fn filter_incoming_headers_strips_hop_by_hop_and_configured_headers() {
    let mut incoming = HeaderMap::new();
    incoming.insert(
        HeaderName::from_static("connection"),
        HeaderValue::from_static("x-hop-secret, keep-alive"),
    );
    incoming.insert(
        HeaderName::from_static("x-hop-secret"),
        HeaderValue::from_static("drop-me"),
    );
    incoming.insert(
        HeaderName::from_static("keep-alive"),
        HeaderValue::from_static("timeout=5"),
    );
    incoming.insert(
        HeaderName::from_static("x-profile-strip"),
        HeaderValue::from_static("drop-profile"),
    );
    incoming.insert(
        HeaderName::from_static("x-slot-strip"),
        HeaderValue::from_static("drop-slot"),
    );
    incoming.append(
        HeaderName::from_static("x-keep"),
        HeaderValue::from_static("v1"),
    );
    incoming.append(
        HeaderName::from_static("x-keep"),
        HeaderValue::from_static("v2"),
    );

    let out = filter_incoming_headers(
        &incoming,
        &s(&["  X-Profile-Strip  "]),
        &s(&["\tx-slot-strip\n"]),
    );

    assert!(!out.contains_key("connection"));
    assert!(!out.contains_key("x-hop-secret"));
    assert!(!out.contains_key("keep-alive"));
    assert!(!out.contains_key("x-profile-strip"));
    assert!(!out.contains_key("x-slot-strip"));

    let kept: Vec<&str> = out
        .get_all("x-keep")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(kept, vec!["v1", "v2"]);
}

#[test]
fn apply_injected_headers_overrides_and_skips_invalid_entries() {
    let mut out = HeaderMap::new();
    out.insert(
        HeaderName::from_static("x-shared"),
        HeaderValue::from_static("incoming"),
    );

    let mut profile_inject = BTreeMap::new();
    profile_inject.insert("x-shared".to_string(), "profile".to_string());
    profile_inject.insert("x-profile-only".to_string(), "p1".to_string());
    profile_inject.insert("bad header name".to_string(), "ignored".to_string());
    profile_inject.insert("x-bad-val".to_string(), "line1\r\nline2".to_string());

    let mut slot_inject = BTreeMap::new();
    slot_inject.insert("x-shared".to_string(), "slot".to_string());
    slot_inject.insert("x-slot-only".to_string(), "s1".to_string());
    slot_inject.insert(String::new(), "empty-name".to_string());

    apply_injected_headers(&mut out, &profile_inject, &slot_inject);

    assert_eq!(out.get("x-shared"), Some(&HeaderValue::from_static("slot")));
    assert_eq!(
        out.get("x-profile-only"),
        Some(&HeaderValue::from_static("p1"))
    );
    assert_eq!(
        out.get("x-slot-only"),
        Some(&HeaderValue::from_static("s1"))
    );
    assert!(!out.contains_key("x-bad-val"));
    assert_eq!(out.len(), 3);
}
