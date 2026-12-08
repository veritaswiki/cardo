use super::DefaultIdentity;
use cardo_core::config::{normalize_route_path, path_matches_prefix};
use cardo_core::crypto::constant_time_str_eq;
use cardo_core::module::{AuthError, AuthPrincipal, AuthRequest, AuthScheme};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};

const MAX_BEARER_TOKEN_BYTES: usize = 8192;

fn validate_session_token(raw: &str) -> Option<String> {
    if raw.chars().any(|c| c.is_ascii_control()) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_BEARER_TOKEN_BYTES {
        return None;
    }
    Some(trimmed.to_string())
}

impl DefaultIdentity {
    pub(super) fn extract_bearer(req: &AuthRequest) -> Option<String> {
        let mut header_auths = req
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str());
        let header_auth = match (header_auths.next(), header_auths.next()) {
            (None, _) => None,
            (Some(first), None) => Some(first),
            (Some(_), Some(_)) => return None,
        };
        let raw = match (req.authorization.as_deref(), header_auth) {
            (Some(direct), Some(from_header)) => {
                if direct.trim() != from_header.trim()
                    || from_header.chars().any(|c| c.is_ascii_control())
                {
                    return None;
                }
                direct
            }
            (Some(direct), None) => direct,
            (None, Some(from_header)) => from_header,
            (None, None) => return None,
        };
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
            && let Some(tok) = validate_session_token(val)
        {
            return Some(tok);
        }
        if let Some((_, cookie_hdr)) = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        {
            for pair in cookie_hdr.split(';') {
                if let Some((k, v)) = pair.trim().split_once('=')
                    && k.trim() == "cardo_session"
                    && let Some(tok) = validate_session_token(v)
                {
                    return Some(tok);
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
            && !expected.is_empty()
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
            && !expected.is_empty()
        {
            if constant_time_str_eq(&token, &expected) {
                return Ok(AuthPrincipal {
                    subject: "admin".to_string(),
                    scheme: AuthScheme::AdminSession,
                    scopes: vec!["cardo:admin".to_string()],
                    audience: req.resource_uri.clone(),
                    client_id: Some("admin_session".to_string()),
                });
            }
            if token.split('.').count() == 3 {
                let mut validation = Validation::new(Algorithm::HS256);
                validation.validate_exp = true;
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
                        .filter(|s| !s.chars().any(|c| c.is_ascii_control()))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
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
            if expected.is_empty() || !constant_time_str_eq(&token, &expected) {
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
    if header.chars().any(|c| c.is_ascii_control()) {
        return None;
    }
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
    if tok.is_empty()
        || tok.len() > MAX_BEARER_TOKEN_BYTES
        || tok
            .chars()
            .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        None
    } else {
        Some(tok.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn make_req(authorization: Option<&str>, headers: &[(&str, &str)]) -> AuthRequest {
        AuthRequest {
            method: "GET".to_string(),
            path: "/api/status".to_string(),
            authorization: authorization.map(ToString::to_string),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect::<BTreeMap<_, _>>(),
            required_scheme: None,
            resource_uri: None,
        }
    }

    #[test]
    fn parse_bearer_token_enforces_bounds_and_control_chars() {
        let max_tok = "a".repeat(MAX_BEARER_TOKEN_BYTES);
        assert_eq!(
            parse_bearer_token(&format!("Bearer {max_tok}")),
            Some(max_tok)
        );

        let too_long = "a".repeat(MAX_BEARER_TOKEN_BYTES + 1);
        assert_eq!(parse_bearer_token(&format!("Bearer {too_long}")), None);

        assert_eq!(parse_bearer_token("Bearer tok\x00en"), None);
        assert_eq!(parse_bearer_token("Bearer tok\nen"), None);
        assert_eq!(parse_bearer_token("Bearer tok\ren"), None);
        assert_eq!(parse_bearer_token("Bearer tok\x7fen"), None);
        assert_eq!(parse_bearer_token("Bearer tok en"), None);
    }

    #[test]
    fn parse_bearer_token_accepts_mixed_case_scheme() {
        assert_eq!(
            parse_bearer_token("Bearer tok_123"),
            Some("tok_123".to_string())
        );
        assert_eq!(
            parse_bearer_token("bearer tok_123"),
            Some("tok_123".to_string())
        );
        assert_eq!(
            parse_bearer_token("BeArEr tok_123"),
            Some("tok_123".to_string())
        );
    }

    #[test]
    fn extract_bearer_fails_closed_on_conflicting_or_duplicate_authorization() {
        let conflicting = make_req(Some("Bearer tok_a"), &[("Authorization", "Bearer tok_b")]);
        assert_eq!(DefaultIdentity::extract_bearer(&conflicting), None);

        let matching = make_req(
            Some("Bearer tok_a"),
            &[("authorization", "  Bearer tok_a  ")],
        );
        assert_eq!(
            DefaultIdentity::extract_bearer(&matching),
            Some("tok_a".to_string())
        );

        let duplicate_headers = make_req(
            None,
            &[
                ("Authorization", "Bearer tok_a"),
                ("authorization", "Bearer tok_a"),
            ],
        );
        assert_eq!(DefaultIdentity::extract_bearer(&duplicate_headers), None);
    }

    #[test]
    fn extract_admin_session_token_rejects_oversized_and_control_values() {
        let too_long = "s".repeat(MAX_BEARER_TOKEN_BYTES + 1);

        let oversized_hdr = make_req(None, &[("X-Cardo-Session", &too_long)]);
        assert_eq!(
            DefaultIdentity::extract_admin_session_token(&oversized_hdr),
            None
        );

        let ctrl_hdr = make_req(None, &[("x-cardo-session", "sess\x00val")]);
        assert_eq!(
            DefaultIdentity::extract_admin_session_token(&ctrl_hdr),
            None
        );

        let valid_hdr = make_req(None, &[("x-cardo-session", "sess_valid_1")]);
        assert_eq!(
            DefaultIdentity::extract_admin_session_token(&valid_hdr),
            Some("sess_valid_1".to_string())
        );

        let oversized_cookie = make_req(None, &[("Cookie", &format!("cardo_session={too_long}"))]);
        assert_eq!(
            DefaultIdentity::extract_admin_session_token(&oversized_cookie),
            None
        );

        let ctrl_cookie = make_req(None, &[("cookie", "cardo_session=sess\r\nval")]);
        assert_eq!(
            DefaultIdentity::extract_admin_session_token(&ctrl_cookie),
            None
        );

        let valid_cookie = make_req(None, &[("Cookie", "other=1; cardo_session=sess_cookie_2")]);
        assert_eq!(
            DefaultIdentity::extract_admin_session_token(&valid_cookie),
            Some("sess_cookie_2".to_string())
        );
    }
}
