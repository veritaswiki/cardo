mod client_auth;
mod csrf;
#[cfg(test)]
mod tests;

use super::{
    AuthorizeParams, AuthorizeValidation, is_valid_pkce_challenge, validate_client_redirect,
    validate_requested_scopes,
};
use crate::identity::oauth_http::{
    build_redirect_uri, header_value_ci, html_response, parse_request_params, parse_urlencoded,
    redirect_response, render_consent_page, render_error_page,
};
use crate::identity::oauth_store::AuthCodeRecord;
use crate::identity::{AUTH_CODE_TTL_MS, DefaultIdentity, MAX_OAUTH_BODY_BYTES, MAX_PENDING_CODES};
use anyhow::Result;
use cardo_core::crypto::{constant_time_str_eq, random_base64url, sha256_hex};
use cardo_core::module::OAuthHttpResponse;
use chrono::Utc;
use std::collections::BTreeMap;

fn render_redirect_error(
    params: &AuthorizeParams,
    error: &str,
    description: &str,
    base_url: &str,
) -> Result<OAuthHttpResponse> {
    let loc = build_redirect_uri(
        &params.redirect_uri,
        &[
            ("error", error),
            ("error_description", description),
            ("state", &params.state),
            ("iss", base_url),
        ],
    )?;
    Ok(redirect_response(&loc))
}

impl DefaultIdentity {
    pub(in crate::identity) fn handle_authorize(
        &self,
        method: &str,
        query: Option<&str>,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Result<OAuthHttpResponse> {
        if !self.oauth_ready() {
            return Ok(html_response(
                503,
                render_error_page("OAuth Unavailable", "OAuth 2.1 server is not configured."),
            ));
        }
        let Some(base_url) = self.oauth_base_url.as_deref() else {
            return Ok(html_response(
                503,
                render_error_page("OAuth Unavailable", "OAuth 2.1 base URL is missing."),
            ));
        };

        if method.eq_ignore_ascii_case("GET") {
            let map = parse_urlencoded(query.unwrap_or(""));
            let mut params = AuthorizeParams::from_map(&map);
            let client = match self.validate_authorize_params(&mut params) {
                AuthorizeValidation::Valid(c) => c,
                AuthorizeValidation::Fatal(msg) => {
                    return Ok(html_response(
                        400,
                        render_error_page("Invalid Authorization Request", &msg),
                    ));
                }
                AuthorizeValidation::RedirectError { error, description } => {
                    return render_redirect_error(&params, &error, &description, base_url);
                }
            };
            let csrf = self.create_csrf_token(&params)?;
            let html = render_consent_page(base_url, &params, &client, &csrf, None);
            return Ok(html_response(200, html));
        }

        if method.eq_ignore_ascii_case("POST") {
            if body.len() > MAX_OAUTH_BODY_BYTES {
                return Ok(html_response(
                    413,
                    render_error_page("Payload Too Large", "Request body exceeds limit."),
                ));
            }
            let content_type = header_value_ci(headers, "content-type").unwrap_or("");
            let form = match parse_request_params(content_type, body) {
                Ok(p) => p,
                Err(_) => {
                    return Ok(html_response(
                        400,
                        render_error_page(
                            "Invalid Authorization Request",
                            "Malformed request body.",
                        ),
                    ));
                }
            };
            let mut params = AuthorizeParams::from_map(&form);
            let client = match self.validate_authorize_params(&mut params) {
                AuthorizeValidation::Valid(c) => c,
                AuthorizeValidation::Fatal(msg) => {
                    return Ok(html_response(
                        400,
                        render_error_page("Invalid Authorization Request", &msg),
                    ));
                }
                AuthorizeValidation::RedirectError { error, description } => {
                    return render_redirect_error(&params, &error, &description, base_url);
                }
            };

            let has_browser_origin = header_value_ci(headers, "origin").is_some()
                || header_value_ci(headers, "referer").is_some();
            if let Some(csrf_token) = form.get("csrf_token") {
                if !self.verify_csrf_token(csrf_token, &params) {
                    let fresh_csrf = self.create_csrf_token(&params)?;
                    let html = render_consent_page(
                        base_url,
                        &params,
                        &client,
                        &fresh_csrf,
                        Some("Session expired or invalid CSRF token."),
                    );
                    return Ok(html_response(403, html));
                }
            } else if has_browser_origin {
                let fresh_csrf = self.create_csrf_token(&params)?;
                let html = render_consent_page(
                    base_url,
                    &params,
                    &client,
                    &fresh_csrf,
                    Some("Missing CSRF token."),
                );
                return Ok(html_response(403, html));
            }

            let decision = form.get("decision").map(|s| s.trim()).unwrap_or("approve");
            if decision.eq_ignore_ascii_case("deny") {
                return render_redirect_error(
                    &params,
                    "access_denied",
                    "The resource owner denied the request",
                    base_url,
                );
            }

            let oauth = self
                .oauth_cfg()
                .ok_or_else(|| anyhow::anyhow!("oauth21 not configured"))?;
            let expected_passphrase = self.vault.resolve_secret(&oauth.passphrase_ref)?;
            let submitted_passphrase = form.get("passphrase").map(String::as_str).unwrap_or("");
            if !constant_time_str_eq(submitted_passphrase, &expected_passphrase) {
                let fresh_csrf = self.create_csrf_token(&params)?;
                let html = render_consent_page(
                    base_url,
                    &params,
                    &client,
                    &fresh_csrf,
                    Some("Invalid passphrase."),
                );
                return Ok(html_response(403, html));
            }

            let code = random_base64url(32);
            let code_hash = sha256_hex(code.as_bytes());
            let now_ms = Utc::now().timestamp_millis();
            {
                let mut codes = self
                    .auth_codes
                    .write()
                    .map_err(|_| anyhow::anyhow!("auth_codes lock poisoned"))?;
                codes.retain(|_, rec| rec.expires_at_ms > now_ms);
                if codes.len() >= MAX_PENDING_CODES
                    && let Some(oldest_key) = codes
                        .iter()
                        .min_by_key(|(_, rec)| rec.expires_at_ms)
                        .map(|(k, _)| k.clone())
                {
                    codes.remove(&oldest_key);
                }
                codes.insert(
                    code_hash,
                    AuthCodeRecord {
                        client_id: client.client_id,
                        redirect_uri: params.redirect_uri.clone(),
                        code_challenge: params.code_challenge.clone(),
                        scope: params.scope.clone(),
                        resource: params.resource.clone(),
                        expires_at_ms: now_ms + AUTH_CODE_TTL_MS,
                    },
                );
            }

            let loc = build_redirect_uri(
                &params.redirect_uri,
                &[("code", &code), ("state", &params.state), ("iss", base_url)],
            )?;
            return Ok(redirect_response(&loc));
        }

        let mut resp = html_response(
            405,
            render_error_page("Method Not Allowed", "Use GET or POST."),
        );
        resp.headers
            .insert("allow".to_string(), "GET, POST".to_string());
        Ok(resp)
    }

    pub(in crate::identity) fn validate_authorize_params(
        &self,
        params: &mut AuthorizeParams,
    ) -> AuthorizeValidation {
        let Some(client) = self.resolve_oauth_client(&params.client_id) else {
            return AuthorizeValidation::Fatal("Unknown client_id".to_string());
        };
        if !validate_client_redirect(&client, &params.redirect_uri) {
            return AuthorizeValidation::Fatal("Invalid or unregistered redirect_uri".to_string());
        }
        if params.response_type != "code" {
            return AuthorizeValidation::RedirectError {
                error: "unsupported_response_type".to_string(),
                description: "Only response_type=code is supported".to_string(),
            };
        }
        if params.code_challenge_method != "S256"
            || !is_valid_pkce_challenge(&params.code_challenge)
        {
            return AuthorizeValidation::RedirectError {
                error: "invalid_request".to_string(),
                description: "PKCE S256 code_challenge is required".to_string(),
            };
        }
        match self.normalize_oauth_resource(&params.resource) {
            Ok(canonical) => params.resource = canonical,
            Err(()) => {
                return AuthorizeValidation::RedirectError {
                    error: "invalid_target".to_string(),
                    description: "Unsupported RFC 8707 resource parameter".to_string(),
                };
            }
        }
        if let Some(oauth) = self.oauth_cfg()
            && !validate_requested_scopes(&params.scope, &oauth.allowed_scopes)
        {
            return AuthorizeValidation::RedirectError {
                error: "invalid_scope".to_string(),
                description: "Requested scope is not allowed".to_string(),
            };
        }
        AuthorizeValidation::Valid(client)
    }
}
