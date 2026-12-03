//! Static Bearer, Admin Bearer, and Admin Session (cookie / header / HS256 JWT)
//! authentication pipelines.

use super::DefaultIdentity;
use cardo_core::config::{normalize_route_path, path_matches_prefix};
use cardo_core::crypto::constant_time_str_eq;
use cardo_core::module::{AuthError, AuthPrincipal, AuthRequest, AuthScheme};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};

impl DefaultIdentity {
    pub(super) fn extract_bearer(req: &AuthRequest) -> Option<String> {
        let raw = req.authorization.as_deref().or_else(|| {
            req.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.as_str())
        })?;
        parse_bearer_token(raw)
    }

    pub(super) fn extract_admin_session_token(req: &AuthRequest) -> Option<String> {
        if let Some(tok) = Self::extract_bearer(req) {
            return Some(tok);
        }
        if let Some((_, val)) = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-cardo-session"))
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        if let Some((_, cookie_hdr)) = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        {
            for pair in cookie_hdr.split(';') {
                if let Some((k, v)) = pair.trim().split_once('=')
                    && k.trim() == "cardo_session"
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

    pub(super) fn authenticate_admin(
        &self,
        req: &AuthRequest,
        allow_session_header: bool,
    ) -> std::result::Result<AuthPrincipal, AuthError> {
        let presented = if allow_session_header {
            Self::extract_admin_session_token(req)
        } else {
            Self::extract_bearer(req)
        };
        let Some(token) = presented else {
            return Err(AuthError::MissingCredentials {
                www_authenticate: Some("Bearer realm=\"cardo-admin\"".to_string()),
            });
        };

        if let Some(ref bearer_ref) = self.config.admin_bearer_token
            && let Ok(expected) = self.vault.resolve_secret(bearer_ref)
            && constant_time_str_eq(&token, &expected)
        {
            return Ok(AuthPrincipal {
                subject: "admin".to_string(),
                scheme: AuthScheme::AdminSession,
                scopes: vec!["cardo:admin".to_string()],
                audience: req.resource_uri.clone(),
                client_id: Some("admin_bearer".to_string()),
            });
        }

        if let Some(ref session_ref) = self.config.admin_session_secret
            && let Ok(expected) = self.vault.resolve_secret(session_ref)
        {
            // Direct constant-time session token match
            if constant_time_str_eq(&token, &expected) {
                return Ok(AuthPrincipal {
                    subject: "admin".to_string(),
                    scheme: AuthScheme::AdminSession,
                    scopes: vec!["cardo:admin".to_string()],
                    audience: req.resource_uri.clone(),
                    client_id: Some("admin_session".to_string()),
                });
            }
            // Also accept HS256 JWT signed with admin_session_secret
            if token.split('.').count() == 3 {
                let mut validation = Validation::new(Algorithm::HS256);
                validation.validate_aud = false;
                validation.leeway = 30;
                if let Ok(data) = decode::<serde_json::Value>(
                    &token,
                    &DecodingKey::from_secret(expected.as_bytes()),
                    &validation,
                ) {
                    let sub = data
                        .claims
                        .get("sub")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("admin")
                        .to_string();
                    return Ok(AuthPrincipal {
                        subject: sub,
                        scheme: AuthScheme::AdminSession,
                        scopes: vec!["cardo:admin".to_string()],
                        audience: req.resource_uri.clone(),
                        client_id: Some("admin_session_jwt".to_string()),
                    });
                }
            }
        }

        Err(AuthError::InvalidToken {
            reason: "invalid admin credentials".to_string(),
            www_authenticate: Some(
                "Bearer realm=\"cardo-admin\", error=\"invalid_token\"".to_string(),
            ),
        })
    }

    pub(super) fn authenticate_static_bearer(
        &self,
        req: &AuthRequest,
    ) -> std::result::Result<AuthPrincipal, AuthError> {
        let Some(token) = Self::extract_bearer(req) else {
            return Err(AuthError::MissingCredentials {
                www_authenticate: Some("Bearer realm=\"cardo\"".to_string()),
            });
        };

        let norm_path = normalize_route_path(&req.path);
        for client in &self.config.static_bearers {
            let Ok(expected) = self.vault.resolve_secret(&client.token_ref) else {
                continue;
            };
            if !constant_time_str_eq(&token, &expected) {
                continue;
            }
            if !client.allowed_routes.is_empty()
                && !client
                    .allowed_routes
                    .iter()
                    .any(|allowed| path_matches_prefix(&norm_path, allowed))
            {
                return Err(AuthError::Forbidden {
                    reason: format!(
                        "bearer client '{}' is not permitted on this route",
                        client.id
                    ),
                });
            }
            return Ok(AuthPrincipal {
                subject: client.id.clone(),
                scheme: AuthScheme::StaticBearer,
                scopes: client.scopes.clone(),
                audience: req.resource_uri.clone(),
                client_id: Some(client.id.clone()),
            });
        }

        Err(AuthError::InvalidToken {
            reason: "invalid static bearer token".to_string(),
            www_authenticate: Some("Bearer realm=\"cardo\", error=\"invalid_token\"".to_string()),
        })
    }
}

pub(super) fn parse_bearer_token(header: &str) -> Option<String> {
    let trimmed = header.trim();
    let rest = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
        .or_else(|| {
            let (scheme, token) = trimmed.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("bearer") {
                Some(token)
            } else {
                None
            }
        })?;
    let tok = rest.trim();
    if tok.is_empty() || tok.chars().any(char::is_whitespace) {
        None
    } else {
        Some(tok.to_string())
    }
}
