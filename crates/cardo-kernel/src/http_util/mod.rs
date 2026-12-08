mod auth;
pub use auth::*;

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
use std::collections::BTreeMap;

pub const SESSION_COOKIE_NAME: &str = "cardo_session";
pub const OAUTH_STATE_COOKIE_NAME: &str = "cardo_oauth_state";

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

pub fn headers_to_btreemap(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in headers {
        if let Ok(s) = v.to_str() {
            map.insert(k.as_str().to_owned(), s.to_owned());
        }
    }
    map
}

pub fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for hv in headers.get_all(header::COOKIE) {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=')
                && k.trim() == name
            {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

pub fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let mut auth_headers = headers.get_all(header::AUTHORIZATION).iter();
    let first = auth_headers.next()?;
    if auth_headers.next().is_some() {
        return None;
    }
    let raw = first.to_str().ok()?.trim();
    let (scheme, rest) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let tok = rest.trim();
    if tok.is_empty() || tok.chars().any(char::is_whitespace) {
        None
    } else {
        Some(tok.to_string())
    }
}

pub fn extract_session_token(headers: &HeaderMap) -> Option<String> {
    if let Some(bearer) = extract_bearer_token(headers) {
        return Some(bearer);
    }
    if let Some(hdr) = headers
        .get("x-cardo-session")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(hdr.to_string());
    }
    extract_cookie_value(headers, SESSION_COOKIE_NAME)
}

fn first_forwarded_proto(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(',').map(str::trim).find(|part| !part.is_empty()))
}

pub fn should_set_secure_cookie(rt: &RuntimeState, headers: &HeaderMap) -> bool {
    if let Some(explicit) = rt.config.identity.accounts.cookie_secure {
        return explicit;
    }
    if first_forwarded_proto(headers).is_some_and(|proto| proto.eq_ignore_ascii_case("https")) {
        return true;
    }
    rt.config
        .identity
        .accounts
        .public_base_url
        .as_deref()
        .is_some_and(|u| u.trim().starts_with("https://"))
}

fn is_valid_cookie_value_byte(b: u8) -> bool {
    b.is_ascii_graphic() && !matches!(b, b';' | b'"' | b',' | b'\\')
}

fn sanitize_cookie_value(value: &str) -> &str {
    if value.bytes().all(is_valid_cookie_value_byte) {
        value
    } else {
        ""
    }
}

pub fn build_session_cookie_header(
    rt: &RuntimeState,
    headers: &HeaderMap,
    value: &str,
    max_age_secs: u64,
) -> String {
    let clean_value = sanitize_cookie_value(value);
    let secure = if should_set_secure_cookie(rt, headers) {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{SESSION_COOKIE_NAME}={clean_value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{secure}"
    )
}

pub fn build_clear_session_cookie_header(rt: &RuntimeState, headers: &HeaderMap) -> String {
    build_session_cookie_header(rt, headers, "", 0)
}

pub fn build_oauth_state_cookie_header(
    rt: &RuntimeState,
    headers: &HeaderMap,
    value: &str,
    max_age_secs: u64,
) -> String {
    let clean_value = sanitize_cookie_value(value);
    let secure = if should_set_secure_cookie(rt, headers) {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{OAUTH_STATE_COOKIE_NAME}={clean_value}; Path=/api/auth/oauth; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{secure}"
    )
}

pub fn append_set_cookie(resp: &mut Response, cookie_val: &str) {
    if cookie_val.is_empty() || cookie_val.bytes().any(|b| b.is_ascii_control()) {
        return;
    }
    if let Ok(hv) = HeaderValue::from_str(cookie_val) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
}

fn is_valid_host_port(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

pub fn sanitize_host_header(raw: &str) -> Option<String> {
    let host = raw.trim();
    if host.is_empty() || host.len() > 260 {
        return None;
    }
    if host.bytes().any(|b| {
        !b.is_ascii()
            || b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#')
    }) {
        return None;
    }

    if let Some(rest) = host.strip_prefix('[') {
        let (addr, after) = rest.split_once(']')?;
        addr.parse::<std::net::Ipv6Addr>().ok()?;
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            if !is_valid_host_port(port_str) {
                return None;
            }
        }
        return Some(host.to_string());
    }

    if host.contains('[') || host.contains(']') {
        return None;
    }

    let (name, port_opt) = match host.split_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (host, None),
    };
    if let Some(port_str) = port_opt
        && !is_valid_host_port(port_str)
    {
        return None;
    }
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        let bytes = label.as_bytes();
        if bytes.first().is_none_or(|b| !b.is_ascii_alphanumeric())
            || bytes.last().is_none_or(|b| !b.is_ascii_alphanumeric())
        {
            return None;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return None;
        }
    }
    Some(host.to_string())
}

fn resolve_forwarded_proto(headers: &HeaderMap) -> &'static str {
    match first_forwarded_proto(headers) {
        Some(proto) if proto.eq_ignore_ascii_case("https") => "https",
        _ => "http",
    }
}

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
    if let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_host_header)
    {
        let proto = resolve_forwarded_proto(headers);
        return format!("{proto}://{host}{norm_path}");
    }
    norm_path.to_string()
}

pub fn resolve_public_base_url(rt: &RuntimeState, headers: &HeaderMap) -> String {
    if let Some(ref pub_url) = rt.config.identity.accounts.public_base_url
        && !pub_url.trim().is_empty()
    {
        return pub_url.trim().trim_end_matches('/').to_string();
    }
    if let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_host_header)
    {
        let proto = resolve_forwarded_proto(headers);
        return format!("{proto}://{host}");
    }
    format!(
        "http://{}:{}",
        rt.config.server.bind_host, rt.config.server.port
    )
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_utf8_prefix_and_header_extractors_handle_multibyte_and_malformed_inputs() {
        let s = "Aα中🚀B界";
        for max in 0..=(s.len() + 4) {
            let p = safe_utf8_prefix(s, max);
            assert!(p.len() <= max);
            assert!(s.starts_with(p));
        }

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
            HeaderValue::from_static("bEaReR   secret_tok_99 "),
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
            HeaderValue::from_static("Bearer tok_valid"),
        );
        assert_eq!(extract_bearer_token(&mixed_headers), None);
    }

    fn test_runtime_state() -> RuntimeState {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = cardo_core::config::CardoConfig::default();
        let modules = cardo_modules::build_default_modules(&cfg, dir.path().to_path_buf())
            .expect("default modules");
        RuntimeState::new(cfg, modules).expect("runtime state")
    }

    #[test]
    fn cookie_builders_and_append_set_cookie_prevent_attribute_injection() {
        let rt = test_runtime_state();
        let headers = HeaderMap::new();

        assert_eq!(
            build_session_cookie_header(&rt, &headers, "cardo_sid_valid123", 3600),
            "cardo_session=cardo_sid_valid123; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600"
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
            "cardo.example:3426",
            "localhost:8080",
            "127.0.0.1:3426",
            "[::1]",
            "[::1]:3426",
            "[2001:db8::1]:443",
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
            "evil.invalid:99999",
            "evil.invalid:abc",
            "evil.invalid:",
            "::1",
            "[::1]:0",
            "[not-ipv6]:443",
            "bad host",
            "evil.invalid\r\nX-Inject: 1",
            "-bad.example",
            "bad..example",
        ] {
            assert_eq!(
                sanitize_host_header(invalid),
                None,
                "expected None for {invalid:?}"
            );
        }
    }

    #[test]
    fn build_resource_uri_and_resolve_public_base_url_harden_host_and_proto() {
        let rt = test_runtime_state();
        let expected_fallback_base = format!(
            "http://{}:{}",
            rt.config.server.bind_host, rt.config.server.port
        );

        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(header::HOST, HeaderValue::from_static("cardo.example:3426"));
        ok_headers.insert("x-forwarded-proto", HeaderValue::from_static("HTTPS"));
        assert_eq!(
            build_resource_uri(&rt, &ok_headers, "/mcp"),
            "https://cardo.example:3426/mcp"
        );
        assert_eq!(
            resolve_public_base_url(&rt, &ok_headers),
            "https://cardo.example:3426"
        );

        let mut ipv6_headers = HeaderMap::new();
        ipv6_headers.insert(header::HOST, HeaderValue::from_static("[::1]:3426"));
        ipv6_headers.insert("x-forwarded-proto", HeaderValue::from_static("Http"));
        assert_eq!(
            build_resource_uri(&rt, &ipv6_headers, "/mcp"),
            "http://[::1]:3426/mcp"
        );
        assert_eq!(
            resolve_public_base_url(&rt, &ipv6_headers),
            "http://[::1]:3426"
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
                build_session_cookie_header(&rt, &headers, "cardo_sid_123", 3600)
                    .ends_with("; Secure")
            );
        }
    }
}
