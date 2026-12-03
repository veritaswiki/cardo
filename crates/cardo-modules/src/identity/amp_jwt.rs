//! Amp Workload-Identity RS256 JWT verification, remote JWKS TTL cache with
//! proxy support, and offline injectable JWKS verification.

use super::{AudienceClaim, DefaultIdentity, JWKS_CACHE_TTL_SECS, JWKS_REFRESH_COOLDOWN_SECS};
use anyhow::{Context, Result, bail};
use cardo_core::config::AmpJwtConfig;
use cardo_core::module::{AuthError, AuthPrincipal, AuthRequest, AuthScheme};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Deserialize)]
pub(super) struct JwksDocument {
    pub(super) keys: Vec<JwkEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct JwkEntry {
    pub(super) kty: String,
    #[serde(default)]
    pub(super) kid: Option<String>,
    #[serde(default)]
    pub(super) alg: Option<String>,
    #[serde(default, rename = "use")]
    pub(super) key_use: Option<String>,
    #[serde(default)]
    pub(super) n: Option<String>,
    #[serde(default)]
    pub(super) e: Option<String>,
}

#[derive(Clone)]
pub(super) struct CachedJwkKey {
    pub(super) kid: Option<String>,
    pub(super) decoding_key: DecodingKey,
}

#[derive(Default)]
pub(super) struct JwksCache {
    pub(super) keys: Vec<CachedJwkKey>,
    pub(super) fetched_at: Option<Instant>,
    pub(super) last_attempt_at: Option<Instant>,
    pub(super) static_override: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct AmpJwtClaims {
    pub(super) iss: String,
    pub(super) sub: String,
    pub(super) aud: AudienceClaim,
    #[allow(dead_code)]
    pub(super) exp: u64,
    #[allow(dead_code)]
    pub(super) iat: u64,
    #[serde(default)]
    pub(super) token_use: Option<String>,
    #[serde(default)]
    pub(super) user_id: Option<String>,
    #[serde(default)]
    pub(super) scope: Option<String>,
}

pub(super) fn parse_jwks_json(jwks_json: &str) -> Result<Vec<CachedJwkKey>> {
    let doc: JwksDocument =
        serde_json::from_str(jwks_json).context("failed parsing JWKS JSON document")?;
    let mut keys = Vec::new();
    for entry in doc.keys {
        if entry.kty != "RSA" {
            continue;
        }
        if let Some(ref alg) = entry.alg
            && alg != "RS256"
        {
            continue;
        }
        if let Some(ref key_use) = entry.key_use
            && key_use != "sig"
        {
            continue;
        }
        if let (Some(n), Some(e)) = (entry.n.as_deref(), entry.e.as_deref())
            && let Ok(decoding_key) = DecodingKey::from_rsa_components(n, e)
        {
            keys.push(CachedJwkKey {
                kid: entry.kid,
                decoding_key,
            });
        }
    }
    if keys.is_empty() {
        bail!("JWKS document contains no usable RS256 RSA signing keys");
    }
    Ok(keys)
}

impl DefaultIdentity {
    pub fn inject_amp_jwks_json(&self, jwks_json: &str) -> Result<()> {
        let keys = parse_jwks_json(jwks_json)?;
        let mut guard = self
            .jwks_cache
            .write()
            .map_err(|_| anyhow::anyhow!("jwks cache lock poisoned"))?;
        guard.keys = keys;
        guard.fetched_at = Some(Instant::now());
        guard.static_override = true;
        Ok(())
    }

    pub(super) async fn fetch_or_get_amp_jwks(
        &self,
        amp: &AmpJwtConfig,
        required_kid: Option<&str>,
    ) -> std::result::Result<Vec<CachedJwkKey>, AuthError> {
        let now = Instant::now();
        {
            let cache = self
                .jwks_cache
                .read()
                .map_err(|_| AuthError::ServiceUnavailable {
                    reason: "jwks cache unavailable".to_string(),
                })?;
            if cache.static_override {
                return Ok(cache.keys.clone());
            }
            let fresh = cache
                .fetched_at
                .is_some_and(|t| now.duration_since(t) < Duration::from_secs(JWKS_CACHE_TTL_SECS));
            let has_kid = match required_kid {
                Some(kid) => cache.keys.iter().any(|k| k.kid.as_deref() == Some(kid)),
                None => !cache.keys.is_empty(),
            };
            let in_cooldown = cache.last_attempt_at.is_some_and(|t| {
                now.duration_since(t) < Duration::from_secs(JWKS_REFRESH_COOLDOWN_SECS)
            });
            if fresh && (has_kid || in_cooldown) {
                return Ok(cache.keys.clone());
            }
        }

        {
            if let Ok(mut cache) = self.jwks_cache.write() {
                cache.last_attempt_at = Some(now);
            }
        }

        let client = self
            .http_client
            .as_ref()
            .ok_or_else(|| AuthError::ServiceUnavailable {
                reason: "jwks HTTP client unavailable".to_string(),
            })?;

        let resp =
            client
                .get(&amp.jwks_url)
                .send()
                .await
                .map_err(|_| AuthError::ServiceUnavailable {
                    reason: "jwks discovery request failed".to_string(),
                })?;
        if !resp.status().is_success() {
            return Err(AuthError::ServiceUnavailable {
                reason: format!("jwks discovery returned HTTP {}", resp.status().as_u16()),
            });
        }
        let body = resp
            .text()
            .await
            .map_err(|_| AuthError::ServiceUnavailable {
                reason: "failed reading jwks response".to_string(),
            })?;
        let keys = parse_jwks_json(&body).map_err(|_| AuthError::ServiceUnavailable {
            reason: "invalid jwks document".to_string(),
        })?;

        if let Ok(mut cache) = self.jwks_cache.write() {
            cache.keys = keys.clone();
            cache.fetched_at = Some(Instant::now());
        }
        Ok(keys)
    }

    pub(super) async fn authenticate_amp_jwt(
        &self,
        req: &AuthRequest,
    ) -> std::result::Result<AuthPrincipal, AuthError> {
        let Some(amp) = self.config.amp_jwt.as_ref().filter(|a| a.enabled) else {
            return Err(AuthError::ServiceUnavailable {
                reason: "amp_jwt authentication is not enabled".to_string(),
            });
        };

        let Some(token) = Self::extract_bearer(req) else {
            return Err(AuthError::MissingCredentials {
                www_authenticate: Some("Bearer realm=\"amp\"".to_string()),
            });
        };

        let header = decode_header(&token).map_err(|_| AuthError::InvalidToken {
            reason: "malformed JWT header".to_string(),
            www_authenticate: Some("Bearer realm=\"amp\", error=\"invalid_token\"".to_string()),
        })?;

        if header.alg != Algorithm::RS256 {
            return Err(AuthError::InvalidToken {
                reason: "unsupported JWT algorithm (RS256 required)".to_string(),
                www_authenticate: Some("Bearer realm=\"amp\", error=\"invalid_token\"".to_string()),
            });
        }

        let keys = self
            .fetch_or_get_amp_jwks(amp, header.kid.as_deref())
            .await?;

        let candidates: Vec<&CachedJwkKey> = if let Some(ref kid) = header.kid {
            let exact: Vec<&CachedJwkKey> = keys
                .iter()
                .filter(|k| k.kid.as_deref() == Some(kid.as_str()))
                .collect();
            if exact.is_empty() {
                keys.iter().collect()
            } else {
                exact
            }
        } else {
            keys.iter().collect()
        };

        let mut validation = Validation::new(Algorithm::RS256);
        validation.leeway = amp.clock_skew_secs;
        validation.set_issuer(&[amp.issuer.as_str()]);
        validation.set_audience(&[amp.audience.as_str()]);
        validation.set_required_spec_claims(&["exp", "iat", "iss", "aud", "sub"]);

        let mut verified_claims: Option<AmpJwtClaims> = None;
        for key in candidates {
            if let Ok(token_data) = decode::<AmpJwtClaims>(&token, &key.decoding_key, &validation) {
                verified_claims = Some(token_data.claims);
                break;
            }
        }

        let claims = verified_claims.ok_or_else(|| AuthError::InvalidToken {
            reason: "JWT signature or claims verification failed".to_string(),
            www_authenticate: Some("Bearer realm=\"amp\", error=\"invalid_token\"".to_string()),
        })?;

        if claims.iss != amp.issuer || !claims.aud.contains(&amp.audience) {
            return Err(AuthError::InvalidToken {
                reason: "JWT issuer or audience mismatch".to_string(),
                www_authenticate: Some("Bearer realm=\"amp\", error=\"invalid_token\"".to_string()),
            });
        }

        if let Some(ref required_use) = amp.required_token_use
            && claims.token_use.as_deref() != Some(required_use.as_str())
        {
            return Err(AuthError::InvalidToken {
                reason: "JWT token_use claim mismatch".to_string(),
                www_authenticate: Some("Bearer realm=\"amp\", error=\"invalid_token\"".to_string()),
            });
        }

        if !amp.allowed_subjects.is_empty() {
            let sub_ok = amp.allowed_subjects.iter().any(|s| s == &claims.sub);
            let uid_ok = claims
                .user_id
                .as_deref()
                .is_some_and(|u| amp.allowed_subjects.iter().any(|s| s == u));
            if !sub_ok && !uid_ok {
                return Err(AuthError::Forbidden {
                    reason: "JWT subject is not in allowed_subjects".to_string(),
                });
            }
        }

        let scopes = claims
            .scope
            .map(|s| s.split_whitespace().map(String::from).collect())
            .unwrap_or_default();

        Ok(AuthPrincipal {
            subject: claims.user_id.unwrap_or(claims.sub),
            scheme: AuthScheme::AmpJwt,
            scopes,
            audience: claims.aud.first(),
            client_id: None,
        })
    }
}
