use crate::state::RuntimeState;
use axum::http::header::HeaderValue;
use axum::http::{HeaderMap, header};
use axum::response::Response;
use std::collections::BTreeMap;

pub const SESSION_COOKIE_NAME: &str = "cardo_session";
pub const OAUTH_STATE_COOKIE_NAME: &str = "cardo_oauth_state";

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

pub(super) fn first_forwarded_proto(headers: &HeaderMap) -> Option<&str> {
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
