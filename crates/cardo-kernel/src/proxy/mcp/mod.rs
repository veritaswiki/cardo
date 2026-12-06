//! Virtual MCP Streamable HTTP / SSE Data-Plane Proxy (global & multi-tenant workspaces).

use crate::proxy::{DROP_REQUEST_HEADERS, PatScopeKind, authenticate_operator_pat};
use crate::state::{KernelState, RuntimeState, resolve_secret_value};
use axum::extract::Request;
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{HeaderMap, header};
use axum::response::Response;
use cardo_core::config::{
    AiUpstreamConfig, McpProfileConfig, UpstreamAuthMode, build_upstream_auth_header,
    normalize_route_path,
};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Handles a dynamically matched single-operator Virtual MCP Data-Plane request (Streamable HTTP + SSE).
/// Supports lock-free `cardo_pat_` operator tokens as well as configured `IdentitySlot` schemes.
pub async fn handle_mcp_proxy(
    state: Arc<KernelState>,
    rt: Arc<RuntimeState>,
    profile: McpProfileConfig,
    req: Request,
) -> Response {
    let norm_path = normalize_route_path(req.uri().path());
    let token_opt = match authenticate_operator_pat(
        &state,
        &rt,
        req.headers(),
        &norm_path,
        PatScopeKind::Mcp,
    ) {
        Ok(tok) => tok,
        Err(resp) => return resp,
    };
    handle_mcp_proxy_inner(state, rt, token_opt, profile, norm_path, req).await
}

fn build_upstream_headers(
    rt: &RuntimeState,
    incoming: &HeaderMap,
    profile: &McpProfileConfig,
    upstream: &AiUpstreamConfig,
    slot_stripped: &[String],
    slot_injected: &BTreeMap<String, String>,
) -> anyhow::Result<HeaderMap> {
    let mut out = HeaderMap::with_capacity(
        incoming
            .len()
            .saturating_add(profile.inject_headers.len())
            .saturating_add(slot_injected.len())
            .saturating_add(1),
    );
    for (name, val) in incoming {
        let name_str = name.as_str();
        if DROP_REQUEST_HEADERS.contains(&name_str)
            || profile
                .strip_headers
                .iter()
                .any(|h| h.trim().eq_ignore_ascii_case(name_str))
            || slot_stripped
                .iter()
                .any(|h| h.trim().eq_ignore_ascii_case(name_str))
        {
            continue;
        }
        out.append(name.clone(), val.clone());
    }

    match upstream.auth_mode {
        UpstreamAuthMode::None => {
            out.remove(header::AUTHORIZATION);
        }
        UpstreamAuthMode::Passthrough => {
            if let Some(auth_val) = incoming.get(header::AUTHORIZATION) {
                out.insert(header::AUTHORIZATION, auth_val.clone());
            }
        }
        UpstreamAuthMode::BearerInject | UpstreamAuthMode::HeaderInject => {
            let secret_ref = upstream
                .auth_secret_ref
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("missing auth_secret_ref"))?;
            let secret = resolve_secret_value(rt, secret_ref)?;
            if let Some((header_name, header_val)) = build_upstream_auth_header(
                upstream.auth_mode,
                upstream.auth_header.as_deref(),
                Some(&secret),
            ) {
                out.insert(
                    HeaderName::from_bytes(header_name.as_bytes())?,
                    HeaderValue::from_str(&header_val)?,
                );
            }
        }
    }

    for (k, v) in profile.inject_headers.iter().chain(slot_injected.iter()) {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            out.insert(hn, hv);
        }
    }

    Ok(out)
}

fn build_upstream_url(base: &str, query: Option<&str>) -> String {
    match query {
        Some(q) if !q.is_empty() => {
            if base.contains('?') {
                format!("{base}&{q}")
            } else {
                format!("{base}?{q}")
            }
        }
        _ => base.to_string(),
    }
}

pub(in crate::proxy) fn find_sse_frame_end(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len() {
        if i + 1 < buf.len() && buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, 2));
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some((i, 4));
        }
    }
    None
}

/// Rewrites JSON-RPC `data:` frames inside an SSE event block via global `AiPipeSlot::rewrite_mcp_response`.
pub fn rewrite_sse_frame(rt: &RuntimeState, profile_id: &str, raw_frame: &str) -> (String, bool) {
    rewrite_sse_frame_for_target(rt, profile_id, raw_frame)
}

pub(in crate::proxy) fn rewrite_sse_frame_for_target(
    rt: &RuntimeState,
    profile_id: &str,
    raw_frame: &str,
) -> (String, bool) {
    let mut meta_lines: Vec<String> = Vec::new();
    let mut data_lines: Vec<String> = Vec::new();
    let normalized = raw_frame.replace("\r\n", "\n");

    for line in normalized.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest).to_string());
        } else if !line.is_empty() {
            meta_lines.push(line.to_string());
        }
    }

    if data_lines.is_empty() {
        return (raw_frame.to_string(), false);
    }

    let joined_data = data_lines.join("\n");
    let Ok(json_val) = serde_json::from_str::<serde_json::Value>(&joined_data) else {
        return (raw_frame.to_string(), false);
    };

    let rewrite = rt
        .modules
        .ai_pipe()
        .rewrite_mcp_response(profile_id, json_val);
    let Ok(encoded) = serde_json::to_string(&rewrite.body) else {
        return (raw_frame.to_string(), rewrite.truncated);
    };

    let mut out = String::new();
    for m in meta_lines {
        out.push_str(&m);
        out.push('\n');
    }
    out.push_str("data: ");
    out.push_str(&encoded);
    out.push_str("\n\n");
    (out, rewrite.truncated)
}

mod forward;
use forward::handle_mcp_proxy_inner;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_upstream_url_preserves_existing_query_and_handles_empty_query() {
        assert_eq!(
            build_upstream_url("http://127.0.0.1:8080/mcp", None),
            "http://127.0.0.1:8080/mcp"
        );
        assert_eq!(
            build_upstream_url("http://127.0.0.1:8080/mcp", Some("")),
            "http://127.0.0.1:8080/mcp"
        );
        assert_eq!(
            build_upstream_url("http://127.0.0.1:8080/mcp", Some("a=1&b=2")),
            "http://127.0.0.1:8080/mcp?a=1&b=2"
        );
        assert_eq!(
            build_upstream_url("http://127.0.0.1:8080/mcp?x=0", Some("a=1")),
            "http://127.0.0.1:8080/mcp?x=0&a=1"
        );
    }

    #[test]
    fn find_sse_frame_end_handles_lf_crlf_and_incomplete_frames() {
        assert_eq!(find_sse_frame_end(b""), None);
        assert_eq!(find_sse_frame_end(b"data: hello\n"), None);
        assert_eq!(find_sse_frame_end(b"data: hello\n\nnext"), Some((11, 2)));
        assert_eq!(
            find_sse_frame_end(b"data: hello\r\n\r\nnext"),
            Some((11, 4))
        );
    }
}
