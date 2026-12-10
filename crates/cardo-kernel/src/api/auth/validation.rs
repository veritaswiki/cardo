use crate::state::RuntimeState;
use axum::http::header::HeaderValue;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use cardo_core::config::ExternalOAuthProviderConfig;

pub(super) fn validate_username(raw: &str) -> std::result::Result<String, &'static str> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.len() < 2 || clean.len() > 48 {
        return Err("username must be 2..=48 characters");
    }
    let bytes = clean.as_bytes();
    if !bytes
        .first()
        .copied()
        .is_some_and(|b| b.is_ascii_alphanumeric())
    {
        return Err("username must start with a letter or digit");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("username may only contain letters, digits, '.', '_', and '-'");
    }
    Ok(clean)
}

pub(super) fn validate_optional_email(
    raw: Option<&str>,
) -> std::result::Result<Option<String>, &'static str> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if val.len() > 254 || val.chars().any(char::is_whitespace) {
        return Err("invalid email address");
    }
    let Some((local, domain)) = val.split_once('@') else {
        return Err("invalid email address");
    };
    if local.is_empty() || domain.is_empty() || !domain.contains('.') {
        return Err("invalid email address");
    }
    Ok(Some(val.to_ascii_lowercase()))
}

pub(super) fn user_agent_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

pub(super) fn find_oauth_provider<'a>(
    rt: &'a RuntimeState,
    provider_id: &str,
) -> Option<&'a ExternalOAuthProviderConfig> {
    let needle = provider_id.trim();
    rt.config
        .identity
        .accounts
        .oauth_providers
        .iter()
        .find(|p| p.id == needle)
}

pub(super) fn sanitize_relative_redirect(raw: Option<&str>) -> String {
    let Some(s) = raw.map(str::trim) else {
        return "/".to_string();
    };
    if s.starts_with('/')
        && !s.starts_with("//")
        && !s.starts_with("/\\")
        && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        s.to_string()
    } else {
        "/".to_string()
    }
}

pub(super) fn redirect_302(location: &str) -> Response {
    let mut resp = Response::new(axum::body::Body::empty());
    *resp.status_mut() = StatusCode::FOUND;
    if let Ok(hv) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, hv);
    }
    resp
}

pub(super) fn json_string_or_int(val: Option<&serde_json::Value>) -> Option<String> {
    match val {
        Some(serde_json::Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(serde_json::Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}
