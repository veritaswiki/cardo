use super::oauth_server::AuthorizeParams;
use super::oauth_store::ResolvedClient;
use anyhow::{Context, Result, bail};
use cardo_core::module::OAuthHttpResponse;
use std::collections::BTreeMap;
use url::Url;

const MAX_OAUTH_REQUEST_BODY_BYTES: usize = 64 * 1024;
const MAX_OAUTH_PARAMS: usize = 64;

pub(super) fn normalize_base_url(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw.trim()).context("invalid oauth21 public_base_url")?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("oauth21 public_base_url must use http or https scheme");
    }
    if parsed.host_str().is_none() {
        bail!("oauth21 public_base_url must include a host");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("oauth21 public_base_url must not contain userinfo");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        bail!("oauth21 public_base_url must not contain query or fragment");
    }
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
    if body.len() > MAX_OAUTH_REQUEST_BODY_BYTES {
        bail!("OAuth request body exceeds maximum size of {MAX_OAUTH_REQUEST_BODY_BYTES} bytes");
    }
    if content_type
        .to_ascii_lowercase()
        .contains("application/json")
    {
        let obj: serde_json::Value =
            serde_json::from_slice(body).context("invalid JSON request body")?;
        let Some(map) = obj.as_object() else {
            bail!("OAuth JSON request body must be a JSON object");
        };
        if map.len() > MAX_OAUTH_PARAMS {
            bail!("OAuth request exceeds maximum parameter count of {MAX_OAUTH_PARAMS}");
        }
        let mut out = BTreeMap::new();
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_string());
            }
        }
        return Ok(out);
    }
    let raw = std::str::from_utf8(body).context("invalid UTF-8 form body")?;
    let mut out = BTreeMap::new();
    let mut count = 0usize;
    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        count += 1;
        if count > MAX_OAUTH_PARAMS {
            bail!("OAuth request exceeds maximum parameter count of {MAX_OAUTH_PARAMS}");
        }
        out.insert(k.into_owned(), v.into_owned());
    }
    Ok(out)
}

pub(super) fn build_redirect_uri(redirect_uri: &str, pairs: &[(&str, &str)]) -> Result<String> {
    if redirect_uri.chars().any(char::is_control) {
        bail!("redirect_uri must not contain control characters");
    }
    let mut url = Url::parse(redirect_uri).context("invalid redirect_uri")?;
    if !matches!(url.scheme(), "http" | "https") {
        bail!("redirect_uri must use http or https scheme");
    }
    if url.host_str().is_none() {
        bail!("redirect_uri must include a host");
    }
    if url.fragment().is_some() {
        bail!("redirect_uri must not contain fragment");
    }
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
    let sanitized: String = location
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect();
    OAuthHttpResponse {
        status: 302,
        content_type: "text/plain; charset=utf-8".to_string(),
        headers: BTreeMap::from([
            ("location".to_string(), sanitized),
            ("cache-control".to_string(), "no-store".to_string()),
            ("pragma".to_string(), "no-cache".to_string()),
            ("referrer-policy".to_string(), "no-referrer".to_string()),
            ("x-content-type-options".to_string(), "nosniff".to_string()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_base_url_accepts_valid_http_and_https() -> Result<()> {
        assert_eq!(
            normalize_base_url("https://example.com/")?,
            "https://example.com"
        );
        assert_eq!(
            normalize_base_url("  https://example.com/oauth/  ")?,
            "https://example.com/oauth"
        );
        assert_eq!(
            normalize_base_url("http://127.0.0.1:8080/base///")?,
            "http://127.0.0.1:8080/base"
        );
        Ok(())
    }

    #[test]
    fn normalize_base_url_rejects_unsafe_urls() {
        for raw in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "ftp://example.com/oauth",
            "https://user:pass@example.com",
            "https://user@example.com",
            "https://example.com?foo=bar",
            "https://example.com#frag",
        ] {
            assert!(normalize_base_url(raw).is_err(), "expected error for {raw}");
        }
    }

    #[test]
    fn build_redirect_uri_appends_params_and_rejects_unsafe_inputs() -> Result<()> {
        let built = build_redirect_uri(
            "https://client.example.com/cb",
            &[("code", "abc"), ("state", "xyz"), ("empty", "")],
        )?;
        assert_eq!(built, "https://client.example.com/cb?code=abc&state=xyz");

        for bad in [
            "javascript:alert(1)",
            "data:text/html,hello",
            "https://client.example.com/cb#frag",
            "https://client.example.com/cb\r\nX-Injected: 1",
            "https://client.example.com/cb\0",
        ] {
            assert!(
                build_redirect_uri(bad, &[("code", "abc")]).is_err(),
                "expected error for {bad}"
            );
        }
        Ok(())
    }

    #[test]
    fn parse_request_params_handles_valid_json_and_form() -> Result<()> {
        let json_params = parse_request_params(
            "application/json; charset=utf-8",
            br#"{"grant_type":"authorization_code","code":"c1","ignored":123}"#,
        )?;
        assert_eq!(
            json_params.get("grant_type").map(String::as_str),
            Some("authorization_code")
        );
        assert_eq!(json_params.get("code").map(String::as_str), Some("c1"));
        assert!(!json_params.contains_key("ignored"));

        let form_params = parse_request_params(
            "application/x-www-form-urlencoded",
            b"grant_type=authorization_code&code=c2",
        )?;
        assert_eq!(
            form_params.get("grant_type").map(String::as_str),
            Some("authorization_code")
        );
        assert_eq!(form_params.get("code").map(String::as_str), Some("c2"));
        Ok(())
    }

    #[test]
    fn parse_request_params_rejects_non_object_json_and_limits() {
        for bad_json in [
            b"[]".as_slice(),
            b"123".as_slice(),
            b"\"str\"".as_slice(),
            b"null".as_slice(),
            b"true".as_slice(),
        ] {
            assert!(parse_request_params("application/json", bad_json).is_err());
        }

        let oversized = vec![b'a'; MAX_OAUTH_REQUEST_BODY_BYTES + 1];
        assert!(parse_request_params("application/x-www-form-urlencoded", &oversized).is_err());

        let too_many_json = format!(
            "{{{}}}",
            (0..=MAX_OAUTH_PARAMS)
                .map(|i| format!("\"k{i}\":\"v{i}\""))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(parse_request_params("application/json", too_many_json.as_bytes()).is_err());

        let too_many_form = (0..=MAX_OAUTH_PARAMS)
            .map(|i| format!("k{i}=v{i}"))
            .collect::<Vec<_>>()
            .join("&");
        assert!(
            parse_request_params(
                "application/x-www-form-urlencoded",
                too_many_form.as_bytes()
            )
            .is_err()
        );
    }

    #[test]
    fn redirect_response_sets_security_headers_and_strips_crlf() {
        let resp =
            redirect_response("https://client.example.com/cb?code=1\r\nSet-Cookie: evil=1\0");
        assert_eq!(resp.status, 302);
        assert_eq!(
            resp.headers.get("referrer-policy").map(String::as_str),
            Some("no-referrer")
        );
        assert_eq!(
            resp.headers
                .get("x-content-type-options")
                .map(String::as_str),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers.get("location").map(String::as_str),
            Some("https://client.example.com/cb?code=1Set-Cookie: evil=1")
        );
    }
}
