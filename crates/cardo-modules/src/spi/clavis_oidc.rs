//! `ClavisOidcIdentityProvider` using `/.well-known/openid-configuration`,
//! `/oauth/jwks`, PKCE `S256`, and `cardo_roles` claim extraction.

use super::{IdentityProvider, OidcIdentityClaims};
use anyhow::{Result, bail};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cardo_core::crypto::sha256_digest;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde::Deserialize;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub struct ClavisOidcConfig {
    pub issuer_url: String,
    pub audience: String,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OidcDiscoveryDoc {
    pub issuer: String,
    pub jwks_uri: String,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ClavisClaims {
    sub: String,
    email: Option<String>,
    #[serde(default)]
    cardo_roles: Vec<String>,
    #[serde(default)]
    scope: Option<String>,
}

pub struct ClavisOidcIdentityProvider {
    cfg: ClavisOidcConfig,
    client: reqwest::Client,
    cached_jwks: Mutex<Option<(JwkSet, Instant)>>,
}

impl ClavisOidcIdentityProvider {
    pub fn new(cfg: ClavisOidcConfig) -> Result<Self> {
        let timeout = Duration::from_secs(cfg.timeout_secs.clamp(1, 30));
        let client = reqwest::Client::builder().timeout(timeout).build()?;
        Ok(Self {
            cfg,
            client,
            cached_jwks: Mutex::new(None),
        })
    }

    pub fn pkce_s256_challenge(code_verifier: &str) -> Result<String> {
        if code_verifier.len() < 43 {
            bail!("PKCE code_verifier must be at least 43 characters");
        }
        let digest = sha256_digest(code_verifier.as_bytes());
        Ok(URL_SAFE_NO_PAD.encode(digest))
    }

    pub async fn discover(&self) -> Result<OidcDiscoveryDoc> {
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.cfg.issuer_url.trim_end_matches('/')
        );
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("OIDC discovery unreachable"))?;
        if !resp.status().is_success() {
            bail!("OIDC discovery returned HTTP {}", resp.status().as_u16());
        }
        resp.json::<OidcDiscoveryDoc>()
            .await
            .map_err(|_| anyhow::anyhow!("invalid OIDC discovery JSON"))
    }

    async fn fetch_jwks(&self) -> Result<JwkSet> {
        {
            let guard = self.cached_jwks.lock().await;
            if let Some((jwks, exp)) = guard.as_ref()
                && *exp > Instant::now()
            {
                return Ok(jwks.clone());
            }
        }
        let jwks_url = match self.discover().await {
            Ok(doc) => doc.jwks_uri,
            Err(_) => format!("{}/oauth/jwks", self.cfg.issuer_url.trim_end_matches('/')),
        };
        let resp = self
            .client
            .get(&jwks_url)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("JWKS endpoint unreachable"))?;
        if !resp.status().is_success() {
            bail!("JWKS endpoint returned HTTP {}", resp.status().as_u16());
        }
        let jwks: JwkSet = resp
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("invalid JWKS JSON"))?;
        let mut guard = self.cached_jwks.lock().await;
        {
            *guard = Some((jwks.clone(), Instant::now() + Duration::from_secs(300)));
        }
        Ok(jwks)
    }
}

#[async_trait]
impl IdentityProvider for ClavisOidcIdentityProvider {
    fn provider_id(&self) -> &str {
        "clavis-oidc"
    }

    async fn health(&self) -> Result<()> {
        let _ = self.discover().await?;
        Ok(())
    }

    async fn verify_bearer_jwt(&self, token: &str) -> Result<OidcIdentityClaims> {
        let header = decode_header(token).map_err(|_| anyhow::anyhow!("invalid JWT header"))?;
        let kid = header
            .kid
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("JWT missing kid header"))?;
        let jwks = self.fetch_jwks().await?;
        let jwk = jwks
            .find(kid)
            .ok_or_else(|| anyhow::anyhow!("JWT signing key not found in JWKS"))?;
        let decoding_key =
            DecodingKey::from_jwk(jwk).map_err(|_| anyhow::anyhow!("invalid JWK key material"))?;
        let mut validation = Validation::new(Algorithm::ES256);
        validation.algorithms = vec![Algorithm::ES256, Algorithm::RS256];
        validation.set_audience(&[self.cfg.audience.as_str()]);
        validation.set_issuer(&[self.cfg.issuer_url.trim_end_matches('/')]);
        let decoded = decode::<ClavisClaims>(token, &decoding_key, &validation)
            .map_err(|_| anyhow::anyhow!("JWT signature or claims validation failed"))?;
        let scopes = decoded
            .claims
            .scope
            .unwrap_or_default()
            .split_whitespace()
            .map(ToString::to_string)
            .collect();
        Ok(OidcIdentityClaims {
            sub: decoded.claims.sub,
            email: decoded.claims.email,
            cardo_roles: decoded.claims.cardo_roles,
            scopes,
        })
    }
}
