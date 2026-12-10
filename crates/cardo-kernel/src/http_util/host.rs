use super::cookies::first_forwarded_proto;
use crate::state::RuntimeState;
use axum::http::{HeaderMap, header};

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
