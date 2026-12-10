use crate::proxy::{DROP_REQUEST_HEADERS, collect_connection_hop_headers};
use crate::state::{RuntimeState, resolve_secret_value};
use axum::http::HeaderMap;
use axum::http::header::{self, HeaderName, HeaderValue};
use cardo_core::config::{
    AiUpstreamConfig, McpProfileConfig, UpstreamAuthMode, build_upstream_auth_header,
};
use std::collections::BTreeMap;

pub(super) fn filter_incoming_headers(
    incoming: &HeaderMap,
    strip_a: &[String],
    strip_b: &[String],
) -> HeaderMap {
    let dynamic_hops = collect_connection_hop_headers(incoming);
    let mut out = HeaderMap::with_capacity(incoming.len());
    for (name, val) in incoming {
        let key = name.as_str();
        let stripped = DROP_REQUEST_HEADERS.contains(&key)
            || dynamic_hops.contains(key)
            || strip_a
                .iter()
                .chain(strip_b)
                .any(|h| h.trim().eq_ignore_ascii_case(key));
        if !stripped {
            out.append(name.clone(), val.clone());
        }
    }
    out
}

pub(super) fn apply_injected_headers(
    out: &mut HeaderMap,
    inject_a: &BTreeMap<String, String>,
    inject_b: &BTreeMap<String, String>,
) {
    for (k, v) in inject_a.iter().chain(inject_b) {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            out.insert(hn, hv);
        }
    }
}

pub(super) fn build_upstream_headers(
    rt: &RuntimeState,
    incoming: &HeaderMap,
    profile: &McpProfileConfig,
    upstream: &AiUpstreamConfig,
    slot_stripped: &[String],
    slot_injected: &BTreeMap<String, String>,
) -> anyhow::Result<HeaderMap> {
    let mut out = filter_incoming_headers(incoming, &profile.strip_headers, slot_stripped);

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
            if let Some((hn, hv)) = build_upstream_auth_header(
                upstream.auth_mode,
                upstream.auth_header.as_deref(),
                Some(&secret),
            ) {
                out.insert(
                    HeaderName::from_bytes(hn.as_bytes())?,
                    HeaderValue::from_str(&hv)?,
                );
            }
        }
    }

    apply_injected_headers(&mut out, &profile.inject_headers, slot_injected);
    Ok(out)
}

pub(super) fn build_upstream_url(base: &str, query: Option<&str>) -> String {
    match query {
        Some(q) if !q.is_empty() => {
            let sep = if base.contains('?') { '&' } else { '?' };
            format!("{base}{sep}{q}")
        }
        _ => base.to_string(),
    }
}
