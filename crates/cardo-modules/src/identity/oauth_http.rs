//! OAuth 2.1 HTTP utilities: consent/error HTML renderers, URL/form/query parsers,
//! and CORS response builders.

use super::oauth_server::AuthorizeParams;
use super::oauth_store::ResolvedClient;
use anyhow::{Context, Result};
use cardo_core::module::OAuthHttpResponse;
use std::collections::BTreeMap;
use url::Url;

pub(super) fn normalize_base_url(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw.trim()).context("invalid oauth21 public_base_url")?;
    let origin = parsed.origin().ascii_serialization();
    let clean_path = parsed.path().trim_end_matches('/');
    if clean_path.is_empty() || clean_path == "/" {
        Ok(origin)
    } else {
        Ok(format!("{origin}{clean_path}"))
    }
}

pub(super) fn header_value_ci<'a>(
    headers: &'a BTreeMap<String, String>,
    key: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

pub(super) fn parse_urlencoded(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        out.insert(k.into_owned(), v.into_owned());
    }
    out
}

pub(super) fn percent_decode_plus(raw: &str) -> String {
    let fake_qs = format!("v={raw}");
    url::form_urlencoded::parse(fake_qs.as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| raw.to_string())
}

pub(super) fn parse_request_params(
    content_type: &str,
    body: &[u8],
) -> Result<BTreeMap<String, String>> {
    if content_type
        .to_ascii_lowercase()
        .contains("application/json")
    {
        let obj: serde_json::Value =
            serde_json::from_slice(body).context("invalid JSON request body")?;
        let mut out = BTreeMap::new();
        if let Some(map) = obj.as_object() {
            for (k, v) in map {
                if let Some(s) = v.as_str() {
                    out.insert(k.clone(), s.to_string());
                }
            }
        }
        return Ok(out);
    }
    let raw = std::str::from_utf8(body).context("invalid UTF-8 form body")?;
    Ok(parse_urlencoded(raw))
}

pub(super) fn build_redirect_uri(redirect_uri: &str, pairs: &[(&str, &str)]) -> Result<String> {
    let mut url = Url::parse(redirect_uri).context("invalid redirect_uri")?;
    {
        let mut qp = url.query_pairs_mut();
        for (k, v) in pairs {
            if !v.is_empty() {
                qp.append_pair(k, v);
            }
        }
    }
    Ok(url.to_string())
}

pub(super) fn cors_headers() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("access-control-allow-origin".to_string(), "*".to_string()),
        (
            "access-control-allow-methods".to_string(),
            "GET, POST, DELETE, OPTIONS".to_string(),
        ),
        (
            "access-control-allow-headers".to_string(),
            "Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-Id"
                .to_string(),
        ),
        (
            "access-control-expose-headers".to_string(),
            "Mcp-Session-Id, WWW-Authenticate".to_string(),
        ),
        ("cache-control".to_string(), "no-store".to_string()),
        ("pragma".to_string(), "no-cache".to_string()),
    ])
}

pub(super) fn cors_no_content() -> OAuthHttpResponse {
    OAuthHttpResponse {
        status: 204,
        content_type: "text/plain; charset=utf-8".to_string(),
        headers: cors_headers(),
        body: String::new(),
    }
}

pub(super) fn json_response(
    status: u16,
    value: &serde_json::Value,
    extra: &[(&str, &str)],
) -> OAuthHttpResponse {
    let mut headers = cors_headers();
    for (k, v) in extra {
        headers.insert((*k).to_string(), (*v).to_string());
    }
    OAuthHttpResponse {
        status,
        content_type: "application/json; charset=utf-8".to_string(),
        headers,
        body: serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string()),
    }
}

pub(super) fn html_response(status: u16, body: String) -> OAuthHttpResponse {
    OAuthHttpResponse {
        status,
        content_type: "text/html; charset=utf-8".to_string(),
        headers: BTreeMap::from([
            ("cache-control".to_string(), "no-store".to_string()),
            ("pragma".to_string(), "no-cache".to_string()),
            ("x-frame-options".to_string(), "DENY".to_string()),
            ("x-content-type-options".to_string(), "nosniff".to_string()),
            ("referrer-policy".to_string(), "no-referrer".to_string()),
            (
                "content-security-policy".to_string(),
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
                    .to_string(),
            ),
        ]),
        body,
    }
}

pub(super) fn redirect_response(location: &str) -> OAuthHttpResponse {
    OAuthHttpResponse {
        status: 302,
        content_type: "text/plain; charset=utf-8".to_string(),
        headers: BTreeMap::from([
            ("location".to_string(), location.to_string()),
            ("cache-control".to_string(), "no-store".to_string()),
            ("pragma".to_string(), "no-cache".to_string()),
        ]),
        body: String::new(),
    }
}

pub(super) fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub(super) fn render_error_page(title: &str, detail: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{}</title></head><body><h1>{}</h1><p>{}</p></body></html>",
        escape_html(title),
        escape_html(title),
        escape_html(detail)
    )
}

pub(super) fn render_consent_page(
    base_url: &str,
    params: &AuthorizeParams,
    client: &ResolvedClient,
    csrf_token: &str,
    error_message: Option<&str>,
) -> String {
    let err_block = error_message
        .map(|e| format!("<div role=\"alert\">{}</div>", escape_html(e)))
        .unwrap_or_default();
    let display_resource = if params.resource.is_empty() {
        base_url
    } else {
        &params.resource
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Authorize Cardo MCP</title></head><body><main><h1>Authorize Personal MCP Access</h1><p>Issuer: {}</p>{}<dl><dt>Client</dt><dd>{} ({})</dd><dt>Resource</dt><dd>{}</dd><dt>Scope</dt><dd>{}</dd></dl><form method=\"POST\" action=\"/oauth/authorize\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><input type=\"hidden\" name=\"client_id\" value=\"{}\"><input type=\"hidden\" name=\"redirect_uri\" value=\"{}\"><input type=\"hidden\" name=\"response_type\" value=\"{}\"><input type=\"hidden\" name=\"code_challenge\" value=\"{}\"><input type=\"hidden\" name=\"code_challenge_method\" value=\"{}\"><input type=\"hidden\" name=\"state\" value=\"{}\"><input type=\"hidden\" name=\"scope\" value=\"{}\"><input type=\"hidden\" name=\"resource\" value=\"{}\"><label for=\"passphrase\">Passphrase</label><input id=\"passphrase\" name=\"passphrase\" type=\"password\"><button type=\"submit\" name=\"decision\" value=\"approve\">Approve</button><button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button></form></main></body></html>",
        escape_html(base_url),
        err_block,
        escape_html(&client.client_name),
        escape_html(&client.client_id),
        escape_html(display_resource),
        escape_html(&params.scope),
        escape_html(csrf_token),
        escape_html(&params.client_id),
        escape_html(&params.redirect_uri),
        escape_html(&params.response_type),
        escape_html(&params.code_challenge),
        escape_html(&params.code_challenge_method),
        escape_html(&params.state),
        escape_html(&params.scope),
        escape_html(&params.resource),
    )
}
