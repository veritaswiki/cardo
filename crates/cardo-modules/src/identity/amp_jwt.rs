use super::{AudienceClaim, DefaultIdentity, JWKS_CACHE_TTL_SECS, JWKS_REFRESH_COOLDOWN_SECS};
use anyhow::{Context, Result, bail};
use cardo_core::config::AmpJwtConfig;
use cardo_core::module::{AuthError, AuthPrincipal, AuthRequest, AuthScheme};
use cardo_core::update::is_loopback_host;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use url::Url;

const MAX_JWKS_BYTES: usize = 256 * 1024;

fn is_metadata_host(host: &str) -> bool {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(trimmed);
    let normalized = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        normalized.as_str(),
        "metadata.google.internal" | "metadata.goog"
    ) {
        return true;
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4 == Ipv4Addr::new(169, 254, 169, 254),
            IpAddr::V6(v6) => {
                v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4 == Ipv4Addr::new(169, 254, 169, 254))
            }
        };
    }
    false
}

pub(super) fn validate_jwks_url(raw: &str) -> std::result::Result<(), AuthError> {
    let parsed = Url::parse(raw.trim()).map_err(|_| AuthError::ServiceUnavailable {
        reason: "invalid jwks_url".to_string(),
    })?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(AuthError::ServiceUnavailable {
            reason: "unsupported jwks_url scheme".to_string(),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AuthError::ServiceUnavailable {
            reason: "jwks_url must not contain embedded credentials".to_string(),
        });
    }
    let Some(host) = parsed.host_str() else {
        return Err(AuthError::ServiceUnavailable {
            reason: "jwks_url missing host".to_string(),
        });
    };
    if is_metadata_host(host) {
        return Err(AuthError::ServiceUnavailable {
            reason: "jwks_url targets disallowed metadata host".to_string(),
        });
    }
    if parsed.scheme() == "http" && !is_loopback_host(host) {
        return Err(AuthError::ServiceUnavailable {
            reason: "non-loopback HTTP jwks_url is not allowed".to_string(),
        });
    }
    Ok(())
}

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

        validate_jwks_url(&amp.jwks_url)?;

        let mut resp =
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
        let mut raw_bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|_| AuthError::ServiceUnavailable {
                reason: "failed reading jwks response".to_string(),
            })?
        {
            if raw_bytes.len().saturating_add(chunk.len()) > MAX_JWKS_BYTES {
                return Err(AuthError::ServiceUnavailable {
                    reason: "jwks response exceeded size limit".to_string(),
                });
            }
            raw_bytes.extend_from_slice(&chunk);
        }
        let body = String::from_utf8(raw_bytes).map_err(|_| AuthError::ServiceUnavailable {
            reason: "jwks response is not valid UTF-8".to_string(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use cardo_core::config::{IdentityConfig, SecretRef};
    use cardo_core::module::{ModuleManifest, SlotHealth, SlotKind, VaultRefSlot};
    use std::path::PathBuf;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct DummyVault(ModuleManifest);

    impl VaultRefSlot for DummyVault {
        fn manifest(&self) -> &ModuleManifest {
            &self.0
        }
        fn health(&self) -> SlotHealth {
            SlotHealth::Healthy
        }
        fn resolve_secret(&self, _secret_ref: &SecretRef) -> Result<String> {
            Ok("secret".to_string())
        }
        fn resolve_named(&self, _name: &str) -> Result<Option<String>> {
            Ok(None)
        }
        fn redact_text(&self, input: &str) -> String {
            input.to_string()
        }
        fn redact_json(&self, _value: &mut serde_json::Value) {}
    }

    fn test_manifest(slot: SlotKind) -> ModuleManifest {
        ModuleManifest {
            id: "test-mod".to_string(),
            version: "0.1.0".to_string(),
            slot,
            sha256: String::new(),
            ed25519_sig: String::new(),
            capabilities: Vec::new(),
            description: "test".to_string(),
            builtin: true,
        }
    }

    #[test]
    fn validate_jwks_url_rejects_insecure_credentials_and_metadata() {
        let cred_pair = ["https://", "u", ":", "p", "@auth.example.com/jwks.json"].concat();
        let cred_user = ["https://", "u", "@auth.example.com/jwks.json"].concat();
        let meta_v4 = Ipv4Addr::new(169, 254, 169, 254);
        assert!(validate_jwks_url(&cred_pair).is_err());
        assert!(validate_jwks_url(&cred_user).is_err());
        for bad in [
            "http://auth.example.com/.well-known/jwks.json".to_string(),
            format!("https://{meta_v4}/latest/meta-data/"),
            format!("http://{meta_v4}/latest/meta-data/"),
            "https://metadata.google.internal/jwks.json".to_string(),
            "https://metadata.google.internal./jwks.json".to_string(),
            "https://metadata.goog/jwks.json".to_string(),
            "https://[fd00:ec2::254]/jwks.json".to_string(),
            format!("https://[::ffff:{meta_v4}]/jwks.json"),
            "ftp://auth.example.com/jwks.json".to_string(),
        ] {
            assert!(
                validate_jwks_url(&bad).is_err(),
                "jwks_url '{bad}' must be rejected"
            );
        }
        assert!(validate_jwks_url("https://auth.example.com/.well-known/jwks.json").is_ok());
        assert!(validate_jwks_url("http://127.0.0.1:8080/jwks.json").is_ok());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetch_or_get_amp_jwks_rejects_oversized_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let payload_len = MAX_JWKS_BYTES + 1024;
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {payload_len}\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let chunk = vec![b' '; 32 * 1024];
                let mut remaining = payload_len;
                while remaining > 0 {
                    let n = remaining.min(chunk.len());
                    if sock.write_all(&chunk[..n]).await.is_err() {
                        break;
                    }
                    remaining -= n;
                }
            }
        });

        let amp_cfg = AmpJwtConfig {
            enabled: true,
            jwks_url: format!("http://{addr}/jwks.json"),
            ..AmpJwtConfig::default()
        };
        let identity = DefaultIdentity::new(
            test_manifest(SlotKind::Identity),
            IdentityConfig {
                amp_jwt: Some(amp_cfg.clone()),
                ..IdentityConfig::default()
            },
            Vec::new(),
            PathBuf::from("/tmp"),
            Arc::new(DummyVault(test_manifest(SlotKind::VaultRef))),
        );

        match identity.fetch_or_get_amp_jwks(&amp_cfg, None).await {
            Err(AuthError::ServiceUnavailable { reason }) => {
                assert!(
                    reason.contains("size limit"),
                    "expected size limit error, got: {reason}"
                );
            }
            Err(other) => panic!("expected ServiceUnavailable, got: {other:?}"),
            Ok(_) => panic!("oversized JWKS response must be rejected"),
        }
        let _ = server.await;
    }
}
