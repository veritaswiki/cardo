use super::{IdentityProvider, OidcIdentityClaims};
use anyhow::{Result, bail};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cardo_core::crypto::sha256_digest;
use jsonwebtoken::jwk::{JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use url::{Host, Url};

pub(super) const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;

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

fn is_strict_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(v4) => v4.is_loopback(),
        Host::Ipv6(v6) => v6.is_loopback(),
    }
}

fn is_disallowed_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || is_cgnat
}

fn is_disallowed_ipv6(v6: Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || is_ula
        || is_link_local
        || v6.to_ipv4_mapped().is_some()
        || v6.to_ipv4().is_some()
}

fn is_disallowed_domain(domain: &str) -> bool {
    let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
    normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized == "metadata.google.internal"
        || normalized == "metadata.goog"
        || normalized.ends_with(".internal")
        || normalized.ends_with(".local")
}

pub(super) fn validate_endpoint_url(raw: &str) -> Result<Url> {
    let parsed = Url::parse(raw).map_err(|_| anyhow::anyhow!("invalid endpoint URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("endpoint URL must not contain embedded credentials");
    }
    if parsed.fragment().is_some() {
        bail!("endpoint URL must not contain a fragment");
    }
    let host = parsed
        .host()
        .ok_or_else(|| anyhow::anyhow!("endpoint URL missing host"))?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" => {
            if is_strict_loopback_host(&host) {
                Ok(parsed)
            } else {
                bail!("plaintext HTTP endpoint URL is only allowed for loopback hosts");
            }
        }
        _ => bail!("unsupported endpoint URL scheme"),
    }
}

pub(super) async fn read_json_bounded<T: DeserializeOwned>(
    mut resp: reqwest::Response,
    parse_err: &'static str,
) -> Result<T> {
    if let Some(len) = resp.content_length()
        && len > MAX_HTTP_BODY_BYTES as u64
    {
        bail!(
            "HTTP response body exceeds {} byte limit",
            MAX_HTTP_BODY_BYTES
        );
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("failed reading HTTP response body"))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_HTTP_BODY_BYTES {
            bail!(
                "HTTP response body exceeds {} byte limit",
                MAX_HTTP_BODY_BYTES
            );
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|_| anyhow::anyhow!(parse_err))
}

impl ClavisOidcIdentityProvider {
    pub fn new(cfg: ClavisOidcConfig) -> Result<Self> {
        let _ = validate_endpoint_url(&cfg.issuer_url)?;
        let timeout = Duration::from_secs(cfg.timeout_secs.clamp(1, 30));
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            cfg,
            client,
            cached_jwks: Mutex::new(None),
        })
    }

    pub fn pkce_s256_challenge(code_verifier: &str) -> Result<String> {
        if !(43..=128).contains(&code_verifier.len()) {
            bail!("PKCE code_verifier must be between 43 and 128 characters");
        }
        if !code_verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
        {
            bail!("PKCE code_verifier contains invalid RFC 7636 characters");
        }
        let digest = sha256_digest(code_verifier.as_bytes());
        Ok(URL_SAFE_NO_PAD.encode(digest))
    }

    pub(crate) fn validate_jwks_uri(&self, jwks_uri: &str) -> Result<()> {
        let issuer = validate_endpoint_url(&self.cfg.issuer_url)?;
        let jwks = Url::parse(jwks_uri).map_err(|_| anyhow::anyhow!("invalid jwks_uri"))?;
        if !jwks.username().is_empty() || jwks.password().is_some() {
            bail!("jwks_uri must not contain embedded credentials");
        }
        if jwks.fragment().is_some() {
            bail!("jwks_uri must not contain a fragment");
        }
        let host = jwks
            .host()
            .ok_or_else(|| anyhow::anyhow!("jwks_uri missing host"))?;
        if issuer.scheme() == "https" {
            if jwks.scheme() != "https" {
                bail!("jwks_uri must use https when issuer_url uses https");
            }
            match host {
                Host::Domain(domain) => {
                    if is_disallowed_domain(domain) {
                        bail!("jwks_uri domain is disallowed");
                    }
                }
                Host::Ipv4(v4) => {
                    if is_disallowed_ipv4(v4) {
                        bail!("jwks_uri IPv4 address is disallowed");
                    }
                }
                Host::Ipv6(v6) => {
                    if is_disallowed_ipv6(v6) {
                        bail!("jwks_uri IPv6 address is disallowed");
                    }
                }
            }
            return Ok(());
        }
        if !matches!(jwks.scheme(), "http" | "https") {
            bail!("unsupported jwks_uri scheme");
        }
        if !is_strict_loopback_host(&host) {
            bail!("loopback issuer requires loopback jwks_uri");
        }
        Ok(())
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
        let doc: OidcDiscoveryDoc = read_json_bounded(resp, "invalid OIDC discovery JSON").await?;
        if doc.issuer.trim_end_matches('/') != self.cfg.issuer_url.trim_end_matches('/') {
            bail!("OIDC discovery issuer mismatch");
        }
        self.validate_jwks_uri(&doc.jwks_uri)?;
        Ok(doc)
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
        self.validate_jwks_uri(&jwks_url)?;
        let resp = self
            .client
            .get(&jwks_url)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("JWKS endpoint unreachable"))?;
        if !resp.status().is_success() {
            bail!("JWKS endpoint returned HTTP {}", resp.status().as_u16());
        }
        let jwks: JwkSet = read_json_bounded(resp, "invalid JWKS JSON").await?;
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
        if !matches!(header.alg, Algorithm::ES256 | Algorithm::RS256) {
            bail!("unsupported JWT algorithm");
        }
        let kid = header
            .kid
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("JWT missing kid header"))?;
        let jwks = self.fetch_jwks().await?;
        let jwk = jwks
            .find(kid)
            .ok_or_else(|| anyhow::anyhow!("JWT signing key not found in JWKS"))?;
        match jwk.common.public_key_use {
            None | Some(PublicKeyUse::Signature) => {}
            _ => bail!("JWK public_key_use is not signature"),
        }
        if let Some(key_alg) = jwk.common.key_algorithm {
            let matches_header = matches!(
                (key_alg, header.alg),
                (KeyAlgorithm::ES256, Algorithm::ES256) | (KeyAlgorithm::RS256, Algorithm::RS256)
            );
            if !matches_header {
                bail!("JWK key_algorithm does not match JWT header alg");
            }
        }
        let decoding_key =
            DecodingKey::from_jwk(jwk).map_err(|_| anyhow::anyhow!("invalid JWK key material"))?;
        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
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
