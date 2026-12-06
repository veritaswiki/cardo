//! OAuth 2.1 server endpoints: RFC 9728/8414 `.well-known` discovery, RFC 7591 DCR,
//! `/oauth/authorize` (PKCE S256 + CSRF + consent), `/oauth/token` (authorization_code
//! & single-use refresh rotation), and RFC 8707 resource audience isolation.

use super::oauth_http::{cors_no_content, json_response};
use super::oauth_store::{ClientKind, OAuthJwtClaims, RegisteredClient, ResolvedClient};
use super::{AudienceClaim, DefaultIdentity, MAX_DCR_CLIENTS, MAX_OAUTH_BODY_BYTES};
use anyhow::Result;
use cardo_core::config::normalize_route_path;
use cardo_core::crypto::{random_base64url, sha256_hex};
use cardo_core::module::{AuthError, AuthPrincipal, AuthRequest, AuthScheme, OAuthHttpResponse};
use cardo_core::update::is_loopback_host;
use chrono::Utc;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use std::collections::BTreeMap;
use url::Url;

impl DefaultIdentity {
    pub(in crate::identity) fn authenticate_oauth21(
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

    pub(in crate::identity) fn handle_well_known(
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

    pub(in crate::identity) fn handle_dcr_register(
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
}

pub(in crate::identity) struct AuthorizeParams {
    pub(in crate::identity) response_type: String,
    pub(in crate::identity) client_id: String,
    pub(in crate::identity) redirect_uri: String,
    pub(in crate::identity) code_challenge: String,
    pub(in crate::identity) code_challenge_method: String,
    pub(in crate::identity) state: String,
    pub(in crate::identity) scope: String,
    pub(in crate::identity) resource: String,
}

impl AuthorizeParams {
    pub(in crate::identity) fn from_map(map: &BTreeMap<String, String>) -> Self {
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

    pub(in crate::identity) fn binding_hash(&self) -> String {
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

pub(in crate::identity) enum AuthorizeValidation {
    Valid(ResolvedClient),
    Fatal(String),
    RedirectError { error: String, description: String },
}

pub(in crate::identity) fn resource_matches_audience(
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

pub(in crate::identity) fn is_allowed_redirect_uri(uri: &str) -> bool {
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

pub(in crate::identity) fn validate_client_redirect(
    client: &ResolvedClient,
    candidate: &str,
) -> bool {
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

pub(in crate::identity) fn is_valid_pkce_challenge(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(in crate::identity) fn is_valid_pkce_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

mod authorize;
mod token;
