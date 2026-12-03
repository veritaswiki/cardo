//! OAuth 2.1 server endpoints: RFC 9728/8414 `.well-known` discovery, RFC 7591 DCR,
//! `/oauth/authorize` (PKCE S256 + CSRF + consent), `/oauth/token` (authorization_code
//! & single-use refresh rotation), and RFC 8707 resource audience isolation.

use super::oauth_http::{
    build_redirect_uri, cors_no_content, header_value_ci, html_response, json_response,
    parse_request_params, parse_urlencoded, percent_decode_plus, redirect_response,
    render_consent_page, render_error_page,
};
use super::oauth_store::{
    AccessTokenRecord, AuthCodeRecord, ClientKind, OAuthJwtClaims, RefreshTokenRecord,
    RegisteredClient, ResolvedClient,
};
use super::{
    AUTH_CODE_TTL_MS, AudienceClaim, CSRF_TTL_MS, DefaultIdentity, MAX_DCR_CLIENTS,
    MAX_OAUTH_BODY_BYTES, MAX_PENDING_CODES,
};
use anyhow::Result;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use cardo_core::config::normalize_route_path;
use cardo_core::crypto::{
    base64url_decode, base64url_encode, constant_time_str_eq, hmac_sha256_b64url,
    pkce_s256_challenge, random_base64url, sha256_hex,
};
use cardo_core::module::{AuthError, AuthPrincipal, AuthRequest, AuthScheme, OAuthHttpResponse};
use cardo_core::update::is_loopback_host;
use chrono::Utc;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use std::collections::BTreeMap;
use url::Url;

impl DefaultIdentity {
    pub(super) fn authenticate_oauth21(
        &self,
        req: &AuthRequest,
    ) -> std::result::Result<AuthPrincipal, AuthError> {
        let meta_url = self.resource_metadata_url_for_path(&req.path);
        let missing_challenge = meta_url
            .as_deref()
            .map(|u| format!("Bearer resource_metadata=\"{u}\""))
            .unwrap_or_else(|| "Bearer realm=\"oauth\"".to_string());
        let invalid_challenge = meta_url
            .as_deref()
            .map(|u| format!("Bearer error=\"invalid_token\", resource_metadata=\"{u}\""))
            .unwrap_or_else(|| "Bearer realm=\"oauth\", error=\"invalid_token\"".to_string());

        let Some(oauth) = self.oauth_cfg() else {
            return Err(AuthError::ServiceUnavailable {
                reason: "oauth21 authentication is not enabled".to_string(),
            });
        };
        let Some(base_url) = self.oauth_base_url.as_deref() else {
            return Err(AuthError::ServiceUnavailable {
                reason: "oauth21 public_base_url is invalid".to_string(),
            });
        };

        let Some(token) = Self::extract_bearer(req) else {
            return Err(AuthError::MissingCredentials {
                www_authenticate: Some(missing_challenge),
            });
        };

        let expected_resource = self
            .expected_resource_uri(req)
            .unwrap_or_else(|| base_url.to_string());
        let now_ms = Utc::now().timestamp_millis();

        // 1. Check opaque OAuth 2.1 access token store
        let token_hash = sha256_hex(token.as_bytes());
        let opaque_hit = {
            let mut store =
                self.oauth_store
                    .write()
                    .map_err(|_| AuthError::ServiceUnavailable {
                        reason: "oauth state lock poisoned".to_string(),
                    })?;
            store.reload_if_changed();
            store.state.access_tokens.get(&token_hash).cloned()
        };

        if let Some(rec) = opaque_hit {
            if rec.expires_at_ms <= now_ms {
                if let Ok(mut store) = self.oauth_store.write()
                    && store.prune_expired(now_ms)
                {
                    let _ = store.save(now_ms);
                }
                return Err(AuthError::InvalidToken {
                    reason: "oauth access token expired".to_string(),
                    www_authenticate: Some(invalid_challenge),
                });
            }
            if !resource_matches_audience(&rec.resource, &expected_resource, base_url) {
                return Err(AuthError::InvalidToken {
                    reason: "oauth token audience does not match target resource (RFC 8707)"
                        .to_string(),
                    www_authenticate: Some(invalid_challenge),
                });
            }
            let scopes = rec.scope.split_whitespace().map(String::from).collect();
            return Ok(AuthPrincipal {
                subject: rec.subject,
                scheme: AuthScheme::OAuth21,
                scopes,
                audience: Some(rec.resource),
                client_id: Some(rec.client_id),
            });
        }

        // 2. Fallback: HS256 OAuth JWT signed with jwt_secret_ref
        if token.split('.').count() == 3
            && let Ok(jwt_secret) = self.vault.resolve_secret(&oauth.jwt_secret_ref)
        {
            let mut validation = Validation::new(Algorithm::HS256);
            validation.leeway = 30;
            validation.set_issuer(&[base_url]);
            validation.validate_aud = false;
            validation.set_required_spec_claims(&["exp", "iat", "iss", "aud", "sub"]);

            if let Ok(data) = decode::<OAuthJwtClaims>(
                &token,
                &DecodingKey::from_secret(jwt_secret.as_bytes()),
                &validation,
            ) {
                let claims = data.claims;
                if claims.iss == base_url
                    && claims
                        .token_use
                        .as_deref()
                        .is_none_or(|u| u == "mcp_oauth" || u == "mcp_gemini")
                {
                    let aud_ok = match &claims.aud {
                        AudienceClaim::Single(a) => {
                            resource_matches_audience(a, &expected_resource, base_url)
                        }
                        AudienceClaim::Many(list) => list
                            .iter()
                            .any(|a| resource_matches_audience(a, &expected_resource, base_url)),
                    };
                    if aud_ok {
                        let scopes = claims
                            .scope
                            .map(|s| s.split_whitespace().map(String::from).collect())
                            .unwrap_or_default();
                        return Ok(AuthPrincipal {
                            subject: claims.sub,
                            scheme: AuthScheme::OAuth21,
                            scopes,
                            audience: claims.aud.first(),
                            client_id: claims.client_id,
                        });
                    }
                    return Err(AuthError::InvalidToken {
                        reason: "oauth JWT audience does not match target resource (RFC 8707)"
                            .to_string(),
                        www_authenticate: Some(invalid_challenge),
                    });
                }
            }
        }

        Err(AuthError::InvalidToken {
            reason: "invalid oauth21 access token".to_string(),
            www_authenticate: Some(invalid_challenge),
        })
    }

    // -----------------------------------------------------------------------
    // OAuth 2.1 HTTP Endpoint Handlers
    // -----------------------------------------------------------------------

    pub(super) fn handle_well_known(
        &self,
        method: &str,
        path: &str,
    ) -> Result<Option<OAuthHttpResponse>> {
        if !path.starts_with("/.well-known/oauth-") {
            return Ok(None);
        }
        if method.eq_ignore_ascii_case("OPTIONS") {
            return Ok(Some(cors_no_content()));
        }
        if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
            return Ok(Some(json_response(
                405,
                &serde_json::json!({ "error": "method_not_allowed" }),
                &[("allow", "GET, HEAD, OPTIONS")],
            )));
        }

        let Some(oauth) = self.oauth_cfg() else {
            return Ok(Some(json_response(
                503,
                &serde_json::json!({ "error": "temporarily_unavailable" }),
                &[],
            )));
        };
        let Some(base) = self.oauth_base_url.as_deref() else {
            return Ok(Some(json_response(
                503,
                &serde_json::json!({ "error": "temporarily_unavailable" }),
                &[],
            )));
        };

        // RFC 8414 Authorization Server Metadata (root and path-inserted variants)
        if path == "/.well-known/oauth-authorization-server"
            || path.starts_with("/.well-known/oauth-authorization-server/")
        {
            let body = serde_json::json!({
                "issuer": base,
                "authorization_endpoint": format!("{base}/oauth/authorize"),
                "token_endpoint": format!("{base}/oauth/token"),
                "registration_endpoint": format!("{base}/oauth/register"),
                "response_types_supported": ["code"],
                "response_modes_supported": ["query"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": [
                    "none",
                    "client_secret_post",
                    "client_secret_basic"
                ],
                "scopes_supported": oauth.allowed_scopes,
                "authorization_response_iss_parameter_supported": true
            });
            return Ok(Some(json_response(200, &body, &[])));
        }

        // RFC 9728 Protected Resource Metadata (root)
        if path == "/.well-known/oauth-protected-resource" {
            let body = serde_json::json!({
                "resource": base,
                "authorization_servers": [base],
                "bearer_methods_supported": ["header"],
                "scopes_supported": oauth.allowed_scopes,
            });
            return Ok(Some(json_response(200, &body, &[])));
        }

        // RFC 9728 Protected Resource Metadata (subpath)
        if let Some(sub) = path.strip_prefix("/.well-known/oauth-protected-resource") {
            let norm_sub = normalize_route_path(sub);
            if let Some(desc) = self.resources_by_path.get(&norm_sub) {
                let body = serde_json::json!({
                    "resource": desc.resource_uri,
                    "authorization_servers": [base],
                    "bearer_methods_supported": ["header"],
                    "scopes_supported": desc.scopes,
                    "resource_name": desc.resource_name,
                });
                return Ok(Some(json_response(200, &body, &[])));
            }
            return Ok(Some(json_response(
                404,
                &serde_json::json!({ "error": "not_found" }),
                &[],
            )));
        }

        Ok(None)
    }

    pub(super) fn handle_dcr_register(
        &self,
        method: &str,
        body: &[u8],
    ) -> Result<OAuthHttpResponse> {
        if method.eq_ignore_ascii_case("OPTIONS") {
            return Ok(cors_no_content());
        }
        if !method.eq_ignore_ascii_case("POST") {
            return Ok(json_response(
                405,
                &serde_json::json!({ "error": "invalid_request", "error_description": "Method not allowed" }),
                &[("allow", "POST, OPTIONS")],
            ));
        }
        if !self.oauth_ready() {
            return Ok(json_response(
                503,
                &serde_json::json!({ "error": "temporarily_unavailable" }),
                &[],
            ));
        }
        if body.len() > MAX_OAUTH_BODY_BYTES {
            return Ok(json_response(
                413,
                &serde_json::json!({ "error": "invalid_client_metadata", "error_description": "Payload too large" }),
                &[],
            ));
        }

        let payload: serde_json::Value = match serde_json::from_slice::<serde_json::Value>(body) {
            Ok(v) if v.is_object() => v,
            _ => {
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_client_metadata", "error_description": "Invalid JSON object body" }),
                    &[],
                ));
            }
        };

        let redirect_uris: Vec<String> = match payload
            .get("redirect_uris")
            .and_then(serde_json::Value::as_array)
        {
            Some(arr) if !arr.is_empty() && arr.len() <= 20 => {
                let mut uris = Vec::new();
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return Ok(json_response(
                            400,
                            &serde_json::json!({ "error": "invalid_redirect_uri" }),
                            &[],
                        ));
                    };
                    if !is_allowed_redirect_uri(s) {
                        return Ok(json_response(
                            400,
                            &serde_json::json!({
                                "error": "invalid_redirect_uri",
                                "error_description": "redirect_uris must contain valid HTTPS or loopback HTTP URIs without fragments"
                            }),
                            &[],
                        ));
                    }
                    if !uris.contains(&s.to_string()) {
                        uris.push(s.to_string());
                    }
                }
                uris
            }
            _ => {
                return Ok(json_response(
                    400,
                    &serde_json::json!({
                        "error": "invalid_redirect_uri",
                        "error_description": "redirect_uris must be a non-empty list of valid URIs"
                    }),
                    &[],
                ));
            }
        };

        let grant_types: Vec<String> = match payload
            .get("grant_types")
            .and_then(serde_json::Value::as_array)
        {
            Some(arr) if !arr.is_empty() => {
                let mut out = Vec::new();
                for g in arr {
                    let Some(s) = g.as_str() else {
                        return Ok(json_response(
                            400,
                            &serde_json::json!({ "error": "invalid_client_metadata", "error_description": "Unsupported grant_types" }),
                            &[],
                        ));
                    };
                    if s != "authorization_code" && s != "refresh_token" {
                        return Ok(json_response(
                            400,
                            &serde_json::json!({ "error": "invalid_client_metadata", "error_description": "Unsupported grant_types" }),
                            &[],
                        ));
                    }
                    if !out.contains(&s.to_string()) {
                        out.push(s.to_string());
                    }
                }
                out
            }
            _ => vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
            ],
        };

        let response_types: Vec<String> = match payload
            .get("response_types")
            .and_then(serde_json::Value::as_array)
        {
            Some(arr) if !arr.is_empty() => {
                if !arr.iter().all(|v| v.as_str() == Some("code")) {
                    return Ok(json_response(
                        400,
                        &serde_json::json!({ "error": "invalid_client_metadata", "error_description": "Only response_type=code is supported" }),
                        &[],
                    ));
                }
                vec!["code".to_string()]
            }
            _ => vec!["code".to_string()],
        };

        let auth_method = payload
            .get("token_endpoint_auth_method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("none")
            .to_string();
        if !matches!(
            auth_method.as_str(),
            "none" | "client_secret_post" | "client_secret_basic"
        ) {
            return Ok(json_response(
                400,
                &serde_json::json!({ "error": "invalid_client_metadata", "error_description": "Unsupported token_endpoint_auth_method" }),
                &[],
            ));
        }

        let client_name = payload
            .get("client_name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(120).collect::<String>())
            .unwrap_or_else(|| "MCP Client".to_string());

        let scope = payload
            .get("scope")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(200).collect::<String>())
            .unwrap_or_else(|| "mcp:tools".to_string());

        let client_id = format!("dcr_{}", random_base64url(16));
        let issued_at = Utc::now().timestamp();
        let (client_secret, client_secret_hash) = if auth_method != "none" {
            let sec = format!("cs_{}", random_base64url(32));
            let hash = sha256_hex(sec.as_bytes());
            (Some(sec), Some(hash))
        } else {
            (None, None)
        };

        let record = RegisteredClient {
            client_id: client_id.clone(),
            client_name: client_name.clone(),
            redirect_uris: redirect_uris.clone(),
            grant_types: grant_types.clone(),
            response_types: response_types.clone(),
            token_endpoint_auth_method: auth_method.clone(),
            scope: scope.clone(),
            client_id_issued_at: issued_at,
            client_secret_hash,
        };

        {
            let mut store = self
                .oauth_store
                .write()
                .map_err(|_| anyhow::anyhow!("oauth state lock poisoned"))?;
            store.reload_if_changed();
            if store.state.clients.len() >= MAX_DCR_CLIENTS
                && let Some(oldest_id) = store
                    .state
                    .clients
                    .iter()
                    .min_by_key(|(_, c)| c.client_id_issued_at)
                    .map(|(id, _)| id.clone())
            {
                store.state.clients.remove(&oldest_id);
            }
            store.state.clients.insert(client_id.clone(), record);
            store.save(Utc::now().timestamp_millis())?;
        }

        let mut resp_obj = serde_json::json!({
            "client_id": client_id,
            "client_id_issued_at": issued_at,
            "client_name": client_name,
            "redirect_uris": redirect_uris,
            "grant_types": grant_types,
            "response_types": response_types,
            "token_endpoint_auth_method": auth_method,
            "scope": scope,
        });
        if let Some(sec) = client_secret
            && let Some(map) = resp_obj.as_object_mut()
        {
            map.insert("client_secret".to_string(), serde_json::Value::String(sec));
            map.insert("client_secret_expires_at".to_string(), serde_json::json!(0));
        }
        Ok(json_response(201, &resp_obj, &[]))
    }

    pub(super) fn resolve_oauth_client(&self, client_id: &str) -> Option<ResolvedClient> {
        let id = client_id.trim();
        if id.is_empty() {
            return None;
        }
        if let Some(oauth) = self.oauth_cfg()
            && let Some(ref static_id) = oauth.static_client_id
            && constant_time_str_eq(id, static_id)
        {
            let has_secret = oauth.static_client_secret_ref.is_some();
            return Some(ResolvedClient {
                kind: ClientKind::Static,
                client_id: static_id.clone(),
                client_name: "Pre-provisioned Client".to_string(),
                redirect_uris: Vec::new(),
                token_endpoint_auth_method: if has_secret {
                    "client_secret_basic".to_string()
                } else {
                    "none".to_string()
                },
                client_secret_hash: None,
            });
        }

        let mut store = self.oauth_store.write().ok()?;
        store.reload_if_changed();
        let dcr = store.state.clients.get(id)?.clone();
        Some(ResolvedClient {
            kind: ClientKind::Dcr,
            client_id: dcr.client_id,
            client_name: dcr.client_name,
            redirect_uris: dcr.redirect_uris,
            token_endpoint_auth_method: dcr.token_endpoint_auth_method,
            client_secret_hash: dcr.client_secret_hash,
        })
    }

    pub(super) fn normalize_oauth_resource(&self, raw: &str) -> std::result::Result<String, ()> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(String::new());
        }
        let parsed = Url::parse(trimmed).map_err(|_| ())?;
        if parsed.fragment().is_some() || parsed.query().is_some() {
            return Err(());
        }
        let origin = parsed.origin().ascii_serialization();
        let clean_path = parsed.path().trim_end_matches('/');
        let canonical = if clean_path.is_empty() || clean_path == "/" {
            origin
        } else {
            format!("{origin}{clean_path}")
        };
        if !self.valid_resources.contains(&canonical) {
            return Err(());
        }
        Ok(canonical)
    }

    pub(super) fn create_csrf_token(&self, binding: &AuthorizeParams) -> Result<String> {
        let oauth = self
            .oauth_cfg()
            .ok_or_else(|| anyhow::anyhow!("oauth21 not configured"))?;
        let secret = self.vault.resolve_secret(&oauth.csrf_secret_ref)?;
        let payload = serde_json::json!({
            "n": random_base64url(16),
            "exp": Utc::now().timestamp_millis() + CSRF_TTL_MS,
            "h": binding.binding_hash(),
        });
        let encoded = base64url_encode(&serde_json::to_vec(&payload)?);
        let sig = hmac_sha256_b64url(secret.as_bytes(), encoded.as_bytes());
        Ok(format!("{encoded}.{sig}"))
    }

    pub(super) fn verify_csrf_token(&self, token: &str, binding: &AuthorizeParams) -> bool {
        let Some(oauth) = self.oauth_cfg() else {
            return false;
        };
        let Ok(secret) = self.vault.resolve_secret(&oauth.csrf_secret_ref) else {
            return false;
        };
        let Some((encoded, sig)) = token.trim().split_once('.') else {
            return false;
        };
        if encoded.is_empty() || sig.is_empty() || sig.contains('.') {
            return false;
        }
        let expected_sig = hmac_sha256_b64url(secret.as_bytes(), encoded.as_bytes());
        if !constant_time_str_eq(sig, &expected_sig) {
            return false;
        }
        let Ok(raw_bytes) = base64url_decode(encoded) else {
            return false;
        };
        let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&raw_bytes) else {
            return false;
        };
        let exp = payload
            .get("exp")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        if exp <= Utc::now().timestamp_millis() {
            return false;
        }
        let hash = payload
            .get("h")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        constant_time_str_eq(hash, &binding.binding_hash())
    }

    pub(super) fn handle_authorize(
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
                    let loc = build_redirect_uri(
                        &params.redirect_uri,
                        &[
                            ("error", &error),
                            ("error_description", &description),
                            ("state", &params.state),
                            ("iss", base_url),
                        ],
                    )?;
                    return Ok(redirect_response(&loc));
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
                    let loc = build_redirect_uri(
                        &params.redirect_uri,
                        &[
                            ("error", &error),
                            ("error_description", &description),
                            ("state", &params.state),
                            ("iss", base_url),
                        ],
                    )?;
                    return Ok(redirect_response(&loc));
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
                let loc = build_redirect_uri(
                    &params.redirect_uri,
                    &[
                        ("error", "access_denied"),
                        ("error_description", "The resource owner denied the request"),
                        ("state", &params.state),
                        ("iss", base_url),
                    ],
                )?;
                return Ok(redirect_response(&loc));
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

    pub(super) fn validate_authorize_params(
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
        AuthorizeValidation::Valid(client)
    }

    pub(super) fn extract_token_client_auth(
        &self,
        headers: &BTreeMap<String, String>,
        params: &BTreeMap<String, String>,
    ) -> std::result::Result<ResolvedClient, ()> {
        let mut basic_id: Option<String> = None;
        let mut basic_secret: Option<String> = None;

        if let Some(auth_hdr) = header_value_ci(headers, "authorization") {
            let trimmed = auth_hdr.trim();
            if let Some(rest) = trimmed
                .strip_prefix("Basic ")
                .or_else(|| trimmed.strip_prefix("basic "))
            {
                let decoded_bytes = BASE64_STD.decode(rest.trim()).map_err(|_| ())?;
                let decoded = String::from_utf8(decoded_bytes).map_err(|_| ())?;
                let (id, sec) = decoded.split_once(':').ok_or(())?;
                if id.is_empty() {
                    return Err(());
                }
                basic_id = Some(percent_decode_plus(id));
                basic_secret = Some(percent_decode_plus(sec));
            }
        }

        let body_id = params
            .get("client_id")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(String::from);
        let body_secret = params.get("client_secret").cloned();

        if let (Some(b), Some(p)) = (&basic_id, &body_id)
            && b != p
        {
            return Err(());
        }
        if basic_secret.is_some() && body_secret.is_some() {
            return Err(());
        }

        let client_id = basic_id.clone().or(body_id).ok_or(())?;
        let client = self.resolve_oauth_client(&client_id).ok_or(())?;
        let presented_secret = basic_secret.or(body_secret);

        match client.kind {
            ClientKind::Static => {
                if let Some(oauth) = self.oauth_cfg()
                    && let Some(ref secret_ref) = oauth.static_client_secret_ref
                {
                    let expected = self.vault.resolve_secret(secret_ref).map_err(|_| ())?;
                    let presented = presented_secret.as_deref().ok_or(())?;
                    if !constant_time_str_eq(presented, &expected) {
                        return Err(());
                    }
                }
                Ok(client)
            }
            ClientKind::Dcr => {
                if client.token_endpoint_auth_method == "none" {
                    if presented_secret.is_some() {
                        return Err(());
                    }
                    return Ok(client);
                }
                let presented = presented_secret.as_deref().ok_or(())?;
                let expected_hash = client.client_secret_hash.as_deref().ok_or(())?;
                if !constant_time_str_eq(&sha256_hex(presented.as_bytes()), expected_hash) {
                    return Err(());
                }
                Ok(client)
            }
        }
    }

    pub(super) fn handle_token(
        &self,
        method: &str,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Result<OAuthHttpResponse> {
        if method.eq_ignore_ascii_case("OPTIONS") {
            return Ok(cors_no_content());
        }
        if !method.eq_ignore_ascii_case("POST") {
            return Ok(json_response(
                405,
                &serde_json::json!({ "error": "invalid_request" }),
                &[("allow", "POST, OPTIONS")],
            ));
        }
        if !self.oauth_ready() {
            return Ok(json_response(
                503,
                &serde_json::json!({ "error": "temporarily_unavailable" }),
                &[],
            ));
        }
        if body.len() > MAX_OAUTH_BODY_BYTES {
            return Ok(json_response(
                413,
                &serde_json::json!({ "error": "invalid_request" }),
                &[],
            ));
        }

        let Some(oauth) = self.oauth_cfg() else {
            return Ok(json_response(
                503,
                &serde_json::json!({ "error": "temporarily_unavailable" }),
                &[],
            ));
        };
        let Some(base_url) = self.oauth_base_url.as_deref() else {
            return Ok(json_response(
                503,
                &serde_json::json!({ "error": "temporarily_unavailable" }),
                &[],
            ));
        };

        let content_type = header_value_ci(headers, "content-type").unwrap_or("");
        let Ok(params) = parse_request_params(content_type, body) else {
            return Ok(json_response(
                400,
                &serde_json::json!({ "error": "invalid_request" }),
                &[],
            ));
        };

        let Ok(client) = self.extract_token_client_auth(headers, &params) else {
            return Ok(json_response(
                401,
                &serde_json::json!({ "error": "invalid_client" }),
                &[("www-authenticate", "Basic realm=\"oauth\"")],
            ));
        };

        let grant_type = params.get("grant_type").map(|s| s.trim()).unwrap_or("");
        let now_ms = Utc::now().timestamp_millis();
        let access_ttl_secs = oauth.access_token_ttl_secs.max(60);
        let refresh_ttl_ms = (oauth.refresh_token_ttl_days.max(1) as i64) * 86_400 * 1000;

        if grant_type == "authorization_code" {
            let code = params.get("code").map(|s| s.trim()).unwrap_or("");
            let redirect_uri = params.get("redirect_uri").map(|s| s.trim()).unwrap_or("");
            let code_verifier = params.get("code_verifier").map(|s| s.trim()).unwrap_or("");
            let raw_resource = params.get("resource").map(|s| s.trim()).unwrap_or("");

            if code.is_empty() || redirect_uri.is_empty() || code_verifier.is_empty() {
                return Ok(json_response(
                    400,
                    &serde_json::json!({
                        "error": "invalid_request",
                        "error_description": "Missing code, redirect_uri, or code_verifier"
                    }),
                    &[],
                ));
            }
            if !is_valid_pkce_verifier(code_verifier) {
                return Ok(json_response(
                    400,
                    &serde_json::json!({
                        "error": "invalid_grant",
                        "error_description": "Invalid PKCE code_verifier format"
                    }),
                    &[],
                ));
            }

            // Single-use: consume authorization code immediately.
            let code_hash = sha256_hex(code.as_bytes());
            let record = {
                let mut codes = self
                    .auth_codes
                    .write()
                    .map_err(|_| anyhow::anyhow!("auth_codes lock poisoned"))?;
                codes.retain(|_, rec| rec.expires_at_ms > now_ms);
                codes.remove(&code_hash)
            };

            let Some(rec) = record else {
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_grant" }),
                    &[],
                ));
            };
            if rec.expires_at_ms <= now_ms
                || rec.client_id != client.client_id
                || rec.redirect_uri != redirect_uri
            {
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_grant" }),
                    &[],
                ));
            }

            let computed = pkce_s256_challenge(code_verifier);
            if !constant_time_str_eq(&computed, &rec.code_challenge) {
                return Ok(json_response(
                    400,
                    &serde_json::json!({
                        "error": "invalid_grant",
                        "error_description": "PKCE S256 verification failed"
                    }),
                    &[],
                ));
            }

            let Ok(norm_res) = self.normalize_oauth_resource(raw_resource) else {
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_target" }),
                    &[],
                ));
            };
            if !rec.resource.is_empty() && !norm_res.is_empty() && rec.resource != norm_res {
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_target" }),
                    &[],
                ));
            }

            let audience = if !norm_res.is_empty() {
                norm_res
            } else if !rec.resource.is_empty() {
                rec.resource
            } else {
                base_url.to_string()
            };

            let family_id = format!("fam_{}", random_base64url(12));
            let access_token = format!("at_{}", random_base64url(32));
            let refresh_token = format!("rt_{}", random_base64url(32));
            let access_hash = sha256_hex(access_token.as_bytes());
            let refresh_hash = sha256_hex(refresh_token.as_bytes());

            {
                let mut store = self
                    .oauth_store
                    .write()
                    .map_err(|_| anyhow::anyhow!("oauth state lock poisoned"))?;
                store.reload_if_changed();
                store.state.access_tokens.insert(
                    access_hash,
                    AccessTokenRecord {
                        client_id: client.client_id.clone(),
                        subject: "owner".to_string(),
                        scope: rec.scope.clone(),
                        resource: audience.clone(),
                        family_id: family_id.clone(),
                        issued_at_ms: now_ms,
                        expires_at_ms: now_ms + (access_ttl_secs as i64) * 1000,
                    },
                );
                store.state.refresh_tokens.insert(
                    refresh_hash,
                    RefreshTokenRecord {
                        client_id: client.client_id,
                        subject: "owner".to_string(),
                        scope: rec.scope.clone(),
                        resource: audience.clone(),
                        family_id,
                        issued_at_ms: now_ms,
                        expires_at_ms: now_ms + refresh_ttl_ms,
                    },
                );
                store.save(now_ms)?;
            }

            return Ok(json_response(
                200,
                &serde_json::json!({
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": access_ttl_secs,
                    "refresh_token": refresh_token,
                    "scope": rec.scope,
                    "resource": audience,
                }),
                &[],
            ));
        }

        if grant_type == "refresh_token" {
            let refresh_token = params.get("refresh_token").map(|s| s.trim()).unwrap_or("");
            let raw_resource = params.get("resource").map(|s| s.trim()).unwrap_or("");
            if refresh_token.is_empty() {
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_request", "error_description": "Missing refresh_token" }),
                    &[],
                ));
            }
            let Ok(norm_res) = self.normalize_oauth_resource(raw_resource) else {
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_target" }),
                    &[],
                ));
            };

            let old_hash = sha256_hex(refresh_token.as_bytes());
            let mut store = self
                .oauth_store
                .write()
                .map_err(|_| anyhow::anyhow!("oauth state lock poisoned"))?;
            store.reload_if_changed();

            // OAuth 2.1 strict single-use refresh rotation: detect replay & revoke family!
            if let Some(compromised_family) =
                store.state.rotated_refresh_hashes.get(&old_hash).cloned()
            {
                store
                    .state
                    .refresh_tokens
                    .retain(|_, r| r.family_id != compromised_family);
                store
                    .state
                    .access_tokens
                    .retain(|_, a| a.family_id != compromised_family);
                let _ = store.save(now_ms);
                return Ok(json_response(
                    400,
                    &serde_json::json!({
                        "error": "invalid_grant",
                        "error_description": "Refresh token reuse detected; token family revoked"
                    }),
                    &[],
                ));
            }

            let Some(rec) = store.state.refresh_tokens.remove(&old_hash) else {
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_grant" }),
                    &[],
                ));
            };
            if rec.expires_at_ms <= now_ms || rec.client_id != client.client_id {
                let _ = store.save(now_ms);
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_grant" }),
                    &[],
                ));
            }

            // Enforce RFC 8707 resource boundary on refresh.
            let mut audience = rec.resource.clone();
            if !norm_res.is_empty() {
                if !rec.resource.is_empty() && rec.resource != base_url && norm_res != rec.resource
                {
                    // Put back untouched since resource check failed before rotation.
                    store.state.refresh_tokens.insert(old_hash, rec);
                    return Ok(json_response(
                        400,
                        &serde_json::json!({ "error": "invalid_target" }),
                        &[],
                    ));
                }
                audience = norm_res;
            }

            // Rotate refresh token and issue fresh opaque access + refresh pair.
            store
                .state
                .rotated_refresh_hashes
                .insert(old_hash, rec.family_id.clone());

            let new_access = format!("at_{}", random_base64url(32));
            let new_refresh = format!("rt_{}", random_base64url(32));
            let new_access_hash = sha256_hex(new_access.as_bytes());
            let new_refresh_hash = sha256_hex(new_refresh.as_bytes());

            store.state.access_tokens.insert(
                new_access_hash,
                AccessTokenRecord {
                    client_id: client.client_id.clone(),
                    subject: rec.subject.clone(),
                    scope: rec.scope.clone(),
                    resource: audience.clone(),
                    family_id: rec.family_id.clone(),
                    issued_at_ms: now_ms,
                    expires_at_ms: now_ms + (access_ttl_secs as i64) * 1000,
                },
            );
            store.state.refresh_tokens.insert(
                new_refresh_hash,
                RefreshTokenRecord {
                    client_id: client.client_id,
                    subject: rec.subject,
                    scope: rec.scope.clone(),
                    resource: rec.resource,
                    family_id: rec.family_id,
                    issued_at_ms: now_ms,
                    expires_at_ms: now_ms + refresh_ttl_ms,
                },
            );
            store.save(now_ms)?;

            return Ok(json_response(
                200,
                &serde_json::json!({
                    "access_token": new_access,
                    "token_type": "Bearer",
                    "expires_in": access_ttl_secs,
                    "refresh_token": new_refresh,
                    "scope": rec.scope,
                    "resource": audience,
                }),
                &[],
            ));
        }

        Ok(json_response(
            400,
            &serde_json::json!({ "error": "unsupported_grant_type" }),
            &[],
        ))
    }
}

pub(super) struct AuthorizeParams {
    pub(super) response_type: String,
    pub(super) client_id: String,
    pub(super) redirect_uri: String,
    pub(super) code_challenge: String,
    pub(super) code_challenge_method: String,
    pub(super) state: String,
    pub(super) scope: String,
    pub(super) resource: String,
}

impl AuthorizeParams {
    pub(super) fn from_map(map: &BTreeMap<String, String>) -> Self {
        let get = |k: &str| map.get(k).map(|v| v.trim().to_string()).unwrap_or_default();
        let scope = get("scope");
        Self {
            response_type: get("response_type"),
            client_id: get("client_id"),
            redirect_uri: get("redirect_uri"),
            code_challenge: get("code_challenge"),
            code_challenge_method: get("code_challenge_method"),
            state: get("state"),
            scope: if scope.is_empty() {
                "mcp:tools".to_string()
            } else {
                scope
            },
            resource: get("resource"),
        }
    }

    pub(super) fn binding_hash(&self) -> String {
        let canonical = serde_json::json!({
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "response_type": self.response_type,
            "code_challenge": self.code_challenge,
            "code_challenge_method": self.code_challenge_method,
            "state": self.state,
            "scope": self.scope,
            "resource": self.resource,
        });
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        sha256_hex(&bytes)
    }
}

pub(super) enum AuthorizeValidation {
    Valid(ResolvedClient),
    Fatal(String),
    RedirectError { error: String, description: String },
}

pub(super) fn resource_matches_audience(
    token_resource: &str,
    expected_resource: &str,
    base_url: &str,
) -> bool {
    let tok = token_resource.trim_end_matches('/');
    let exp = expected_resource.trim_end_matches('/');
    let base = base_url.trim_end_matches('/');
    if tok == exp {
        return true;
    }
    // A token minted without a narrower RFC 8707 resource defaults to `base_url`.
    // A token explicitly bound to Resource A (`base/mcp/a`) NEVER matches Resource B (`base/mcp/b`).
    tok == base && (exp == base || exp.starts_with(&format!("{base}/")))
}

pub(super) fn is_allowed_redirect_uri(uri: &str) -> bool {
    if uri.is_empty() || uri.len() > 2048 {
        return false;
    }
    let Ok(parsed) = Url::parse(uri) else {
        return false;
    };
    if parsed.fragment().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    match parsed.scheme() {
        "https" => !host.is_empty(),
        "http" => is_loopback_host(host),
        _ => false,
    }
}

pub(super) fn validate_client_redirect(client: &ResolvedClient, candidate: &str) -> bool {
    if !is_allowed_redirect_uri(candidate) {
        return false;
    }
    if client.kind == ClientKind::Static {
        return true;
    }
    if client.redirect_uris.iter().any(|u| u == candidate) {
        return true;
    }
    // RFC 8252 §7.3: loopback HTTP redirect URIs allow dynamic port numbers.
    let Ok(cand_url) = Url::parse(candidate) else {
        return false;
    };
    if cand_url.scheme() != "http" || !cand_url.host_str().is_some_and(is_loopback_host) {
        return false;
    }
    client.redirect_uris.iter().any(|reg| {
        Url::parse(reg).ok().is_some_and(|reg_url| {
            reg_url.scheme() == "http"
                && reg_url.host_str() == cand_url.host_str()
                && reg_url.path() == cand_url.path()
                && reg_url.query() == cand_url.query()
        })
    })
}

pub(super) fn is_valid_pkce_challenge(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(super) fn is_valid_pkce_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}
