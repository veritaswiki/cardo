//! 乾 (`IdentitySlot`) — Unified authentication pipeline & OAuth 2.1 server:
//! - Static Bearer auth (constant-time via `VaultRefSlot`)
//! - Admin Bearer & Admin Session auth (`/api/*`, `/cardo/mcp`)
//! - Amp Workload-Identity JWT verification (RS256 via `jsonwebtoken`, JWKS
//!   remote fetch + TTL cache + proxy + offline injectable JWKS)
//! - Complete OAuth 2.1 server:
//!   - RFC 9728 `/.well-known/oauth-protected-resource` (+ subpaths)
//!   - RFC 8414 `/.well-known/oauth-authorization-server` (+ subpaths)
//!   - RFC 7591 `POST /oauth/register` (Dynamic Client Registration)
//!   - OAuth 2.1 + PKCE S256 + RFC 8707 + RFC 9207 `iss` `GET/POST /oauth/authorize`
//!   - `POST /oauth/token` (`authorization_code` + single-use `refresh_token` rotation)
//!   - Strict RFC 8707 resource audience isolation & dual 401 isolation
//!   - Safe `0600` persistence under `data_dir/oauth_state.json`
//!
//! Security invariant: NEVER log passphrases, tokens, authorization codes,
//! code_verifiers, client_secrets, or raw claims.

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use cardo_core::config::{
    AmpJwtConfig, IdentityConfig, McpProfileConfig, OAuth21Config, normalize_route_path,
};
use cardo_core::crypto::{
    base64url_decode, base64url_encode, constant_time_str_eq, pkce_s256_challenge, sha256_hex,
    write_file_0600,
};
use cardo_core::module::{
    AuthError, AuthPrincipal, AuthRequest, AuthScheme, Capability, CapabilityGuard, IdentitySlot,
    ModuleManifest, OAuthHttpResponse, SandboxGuard, SlotHealth, VaultRefSlot,
};
use chrono::Utc;
use hmac::{Hmac, Mac};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

const AUTH_CODE_TTL_MS: i64 = 120 * 1000; // 120s one-time auth code
const CSRF_TTL_MS: i64 = 10 * 60 * 1000; // 10m consent form CSRF window
const MAX_DCR_CLIENTS: usize = 100;
const MAX_PENDING_CODES: usize = 500;
const MAX_OAUTH_BODY_BYTES: usize = 32 * 1024;
const JWKS_CACHE_TTL_SECS: u64 = 3600;
const JWKS_REFRESH_COOLDOWN_SECS: u64 = 30;

// ---------------------------------------------------------------------------
// OAuth 2.1 Persisted & Ephemeral State Structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RegisteredClient {
    client_id: String,
    client_name: String,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
    response_types: Vec<String>,
    token_endpoint_auth_method: String,
    scope: String,
    client_id_issued_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_secret_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AccessTokenRecord {
    client_id: String,
    subject: String,
    scope: String,
    resource: String,
    family_id: String,
    issued_at_ms: i64,
    expires_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RefreshTokenRecord {
    client_id: String,
    subject: String,
    scope: String,
    resource: String,
    family_id: String,
    issued_at_ms: i64,
    expires_at_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedOAuthState {
    #[serde(default = "default_state_version")]
    version: u32,
    #[serde(default)]
    clients: BTreeMap<String, RegisteredClient>,
    #[serde(default)]
    access_tokens: BTreeMap<String, AccessTokenRecord>,
    #[serde(default)]
    refresh_tokens: BTreeMap<String, RefreshTokenRecord>,
    /// Tracks rotated refresh token hashes -> family_id so replay triggers
    /// immediate `invalid_grant` and revokes the entire token family.
    #[serde(default)]
    rotated_refresh_hashes: BTreeMap<String, String>,
}

fn default_state_version() -> u32 {
    1
}

#[derive(Debug, Clone)]
struct AuthCodeRecord {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    scope: String,
    resource: String,
    expires_at_ms: i64,
}

#[derive(Debug, Clone)]
struct ResolvedClient {
    kind: ClientKind,
    client_id: String,
    client_name: String,
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: String,
    client_secret_hash: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientKind {
    Static,
    Dcr,
}

#[derive(Debug, Clone)]
struct OAuthStateStore {
    file_path: PathBuf,
    loaded_mtime: Option<SystemTime>,
    state: PersistedOAuthState,
}

impl OAuthStateStore {
    fn new(file_path: PathBuf) -> Self {
        let mut store = Self {
            file_path,
            loaded_mtime: None,
            state: PersistedOAuthState {
                version: 1,
                ..Default::default()
            },
        };
        store.reload_if_changed();
        store
    }

    fn reload_if_changed(&mut self) {
        let Ok(meta) = std::fs::metadata(&self.file_path) else {
            return;
        };
        let mtime = meta.modified().ok();
        if mtime.is_some() && mtime == self.loaded_mtime {
            return;
        }
        if let Ok(raw) = std::fs::read_to_string(&self.file_path)
            && let Ok(parsed) = serde_json::from_str::<PersistedOAuthState>(&raw)
        {
            self.state = parsed;
            self.loaded_mtime = mtime;
        }
    }

    fn prune_expired(&mut self, now_ms: i64) {
        self.state
            .access_tokens
            .retain(|_, rec| rec.expires_at_ms > now_ms);
        self.state
            .refresh_tokens
            .retain(|_, rec| rec.expires_at_ms > now_ms);
        if self.state.rotated_refresh_hashes.len() > 2048 {
            let active_families: BTreeSet<String> = self
                .state
                .refresh_tokens
                .values()
                .map(|r| r.family_id.clone())
                .collect();
            self.state
                .rotated_refresh_hashes
                .retain(|_, fam| active_families.contains(fam));
        }
    }

    fn save(&mut self, now_ms: i64) -> Result<()> {
        self.prune_expired(now_ms);
        let serialized =
            serde_json::to_vec_pretty(&self.state).context("failed serializing OAuth state")?;
        write_file_0600(&self.file_path, &serialized)?;
        self.loaded_mtime = std::fs::metadata(&self.file_path)
            .ok()
            .and_then(|m| m.modified().ok());
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// JWKS & JWT Claim DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct JwksDocument {
    keys: Vec<JwkEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct JwkEntry {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, rename = "use")]
    key_use: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

#[derive(Clone)]
struct CachedJwkKey {
    kid: Option<String>,
    decoding_key: DecodingKey,
}

#[derive(Default)]
struct JwksCache {
    keys: Vec<CachedJwkKey>,
    fetched_at: Option<Instant>,
    last_attempt_at: Option<Instant>,
    static_override: bool,
}

#[derive(Debug, Deserialize)]
struct AmpJwtClaims {
    iss: String,
    sub: String,
    aud: AudienceClaim,
    #[allow(dead_code)]
    exp: u64,
    #[allow(dead_code)]
    iat: u64,
    #[serde(default)]
    token_use: Option<String>,
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OAuthJwtClaims {
    iss: String,
    sub: String,
    aud: AudienceClaim,
    #[allow(dead_code)]
    exp: u64,
    #[allow(dead_code)]
    iat: u64,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    token_use: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AudienceClaim {
    Single(String),
    Many(Vec<String>),
}

impl AudienceClaim {
    fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(s) => s == expected,
            Self::Many(list) => list.iter().any(|s| s == expected),
        }
    }

    fn first(&self) -> Option<String> {
        match self {
            Self::Single(s) => Some(s.clone()),
            Self::Many(list) => list.first().cloned(),
        }
    }
}

#[derive(Debug, Clone)]
struct ProtectedResourceDescriptor {
    resource_uri: String,
    resource_name: String,
    scopes: Vec<String>,
}

// ---------------------------------------------------------------------------
// DefaultIdentity Implementation
// ---------------------------------------------------------------------------

/// Builtin 乾 (`IdentitySlot`) implementation supporting Static Bearer, Admin
/// Session/Bearer, Amp Workload-Identity RS256 JWT + JWKS, and full OAuth 2.1.
pub struct DefaultIdentity {
    manifest: ModuleManifest,
    guard: CapabilityGuard,
    config: IdentityConfig,
    vault: Arc<dyn VaultRefSlot>,
    oauth_base_url: Option<String>,
    resources_by_path: BTreeMap<String, ProtectedResourceDescriptor>,
    valid_resources: BTreeSet<String>,
    oauth_store: RwLock<OAuthStateStore>,
    auth_codes: RwLock<HashMap<String, AuthCodeRecord>>,
    jwks_cache: RwLock<JwksCache>,
    http_client: Option<reqwest::Client>,
}

impl DefaultIdentity {
    pub fn new(
        manifest: ModuleManifest,
        config: IdentityConfig,
        mcp_profiles: Vec<McpProfileConfig>,
        data_dir: PathBuf,
        vault: Arc<dyn VaultRefSlot>,
    ) -> Self {
        let guard = CapabilityGuard::from_manifest(&manifest);
        let oauth_base_url = config
            .oauth21
            .as_ref()
            .filter(|o| o.enabled)
            .and_then(|o| normalize_base_url(&o.public_base_url).ok());

        let mut resources_by_path = BTreeMap::new();
        let mut valid_resources = BTreeSet::new();

        if let Some(ref base) = oauth_base_url {
            valid_resources.insert(base.clone());
            let default_scopes = config
                .oauth21
                .as_ref()
                .map(|o| o.allowed_scopes.clone())
                .unwrap_or_default();
            for prof in &mcp_profiles {
                let norm_path = normalize_route_path(&prof.path);
                let resource_uri = format!("{base}{norm_path}");
                valid_resources.insert(resource_uri.clone());
                let scopes = if prof.scopes.is_empty() {
                    default_scopes.clone()
                } else {
                    prof.scopes.clone()
                };
                resources_by_path.insert(
                    norm_path,
                    ProtectedResourceDescriptor {
                        resource_uri,
                        resource_name: prof
                            .resource_name
                            .clone()
                            .unwrap_or_else(|| format!("Cardo MCP ({})", prof.id)),
                        scopes,
                    },
                );
            }
        }

        let state_file = resolve_oauth_state_path(config.oauth21.as_ref(), &data_dir);
        let http_client = config
            .amp_jwt
            .as_ref()
            .and_then(|amp| build_jwks_http_client(amp.proxy_url.as_deref()).ok());

        Self {
            manifest,
            guard,
            config,
            vault,
            oauth_base_url,
            resources_by_path,
            valid_resources,
            oauth_store: RwLock::new(OAuthStateStore::new(state_file)),
            auth_codes: RwLock::new(HashMap::new()),
            jwks_cache: RwLock::new(JwksCache::default()),
            http_client,
        }
    }

    /// Injects a JWKS JSON document directly into the in-memory verifier cache
    /// (enabling deterministic offline RS256 JWT verification in tests).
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

    fn oauth_cfg(&self) -> Option<&OAuth21Config> {
        self.config.oauth21.as_ref().filter(|o| o.enabled)
    }

    fn oauth_ready(&self) -> bool {
        let Some(cfg) = self.oauth_cfg() else {
            return false;
        };
        self.oauth_base_url.is_some()
            && self.vault.resolve_secret(&cfg.passphrase_ref).is_ok()
            && self.vault.resolve_secret(&cfg.csrf_secret_ref).is_ok()
    }

    fn resource_metadata_url_for_path(&self, path: &str) -> Option<String> {
        let base = self.oauth_base_url.as_deref()?;
        let norm = normalize_route_path(path);
        if norm.is_empty() || norm == "/" {
            Some(format!("{base}/.well-known/oauth-protected-resource"))
        } else {
            Some(format!("{base}/.well-known/oauth-protected-resource{norm}"))
        }
    }

    fn expected_resource_uri(&self, req: &AuthRequest) -> Option<String> {
        if let Some(ref explicit) = req.resource_uri {
            let trimmed = explicit.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        let base = self.oauth_base_url.as_deref()?;
        let norm = normalize_route_path(&req.path);
        if norm.is_empty() || norm == "/" {
            Some(base.to_string())
        } else {
            Some(format!("{base}{norm}"))
        }
    }

    fn extract_bearer(req: &AuthRequest) -> Option<String> {
        let raw = req.authorization.as_deref().or_else(|| {
            req.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.as_str())
        })?;
        parse_bearer_token(raw)
    }

    fn extract_admin_session_token(req: &AuthRequest) -> Option<String> {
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

    fn authenticate_admin(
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

    fn authenticate_static_bearer(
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
                    .any(|allowed| route_matches_prefix(&norm_path, allowed))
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

    async fn fetch_or_get_amp_jwks(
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

    async fn authenticate_amp_jwt(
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

    fn authenticate_oauth21(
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

    fn handle_well_known(&self, method: &str, path: &str) -> Result<Option<OAuthHttpResponse>> {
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

    fn handle_dcr_register(&self, method: &str, body: &[u8]) -> Result<OAuthHttpResponse> {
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

    fn resolve_oauth_client(&self, client_id: &str) -> Option<ResolvedClient> {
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

    fn normalize_oauth_resource(&self, raw: &str) -> std::result::Result<String, ()> {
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

    fn create_csrf_token(&self, binding: &AuthorizeParams) -> Result<String> {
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
        let sig = hmac_sha256_b64url(secret.as_bytes(), encoded.as_bytes())?;
        Ok(format!("{encoded}.{sig}"))
    }

    fn verify_csrf_token(&self, token: &str, binding: &AuthorizeParams) -> bool {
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
        let Ok(expected_sig) = hmac_sha256_b64url(secret.as_bytes(), encoded.as_bytes()) else {
            return false;
        };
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

    fn handle_authorize(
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
            let form = parse_request_params(content_type, body)?;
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

    fn validate_authorize_params(&self, params: &mut AuthorizeParams) -> AuthorizeValidation {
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

    fn extract_token_client_auth(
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

    fn handle_token(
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

#[async_trait]
impl IdentitySlot for DefaultIdentity {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        if self
            .guard
            .check_capability(Capability::ReadSecretsRef)
            .is_err()
        {
            return SlotHealth::Degraded {
                reason: "missing ReadSecretsRef capability".to_string(),
            };
        }
        SlotHealth::Healthy
    }

    async fn authenticate(
        &self,
        req: &AuthRequest,
    ) -> std::result::Result<AuthPrincipal, AuthError> {
        let scheme = req
            .required_scheme
            .as_deref()
            .unwrap_or("any")
            .trim()
            .to_ascii_lowercase();

        match scheme.as_str() {
            "none" | "anonymous" => Ok(AuthPrincipal {
                subject: "anonymous".to_string(),
                scheme: AuthScheme::Anonymous,
                scopes: Vec::new(),
                audience: req.resource_uri.clone(),
                client_id: None,
            }),
            "admin_bearer" => self.authenticate_admin(req, false),
            "admin_session" | "admin" => self.authenticate_admin(req, true),
            "static_bearer" | "bearer" => self.authenticate_static_bearer(req),
            "amp_jwt" => self.authenticate_amp_jwt(req).await,
            "oauth21" | "oauth" => self.authenticate_oauth21(req),
            "oauth21_or_bearer" => match self.authenticate_static_bearer(req) {
                Ok(p) => Ok(p),
                Err(AuthError::Forbidden { reason }) => Err(AuthError::Forbidden { reason }),
                Err(_) => self.authenticate_oauth21(req),
            },
            _ => {
                // Auto-detect when required_scheme is omitted:
                // check admin -> static bearer -> oauth21 -> amp_jwt (never mixing error leaks).
                if let Ok(p) = self.authenticate_admin(req, true) {
                    return Ok(p);
                }
                if let Ok(p) = self.authenticate_static_bearer(req) {
                    return Ok(p);
                }
                if self.oauth_cfg().is_some()
                    && let Ok(p) = self.authenticate_oauth21(req)
                {
                    return Ok(p);
                }
                if self.config.amp_jwt.as_ref().is_some_and(|a| a.enabled) {
                    return self.authenticate_amp_jwt(req).await;
                }
                if Self::extract_bearer(req).is_none() {
                    Err(AuthError::MissingCredentials {
                        www_authenticate: Some("Bearer realm=\"cardo\"".to_string()),
                    })
                } else {
                    Err(AuthError::InvalidToken {
                        reason: "credentials rejected".to_string(),
                        www_authenticate: Some(
                            "Bearer realm=\"cardo\", error=\"invalid_token\"".to_string(),
                        ),
                    })
                }
            }
        }
    }

    async fn handle_oauth_endpoint(
        &self,
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Result<Option<OAuthHttpResponse>> {
        let norm_path = normalize_route_path(path);

        if norm_path.starts_with("/.well-known/oauth-") {
            return self.handle_well_known(method, &norm_path);
        }
        if norm_path == "/oauth/register" {
            return Ok(Some(self.handle_dcr_register(method, body)?));
        }
        if norm_path == "/oauth/authorize" {
            return Ok(Some(self.handle_authorize(method, query, headers, body)?));
        }
        if norm_path == "/oauth/token" {
            return Ok(Some(self.handle_token(method, headers, body)?));
        }
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct AuthorizeParams {
    response_type: String,
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    code_challenge_method: String,
    state: String,
    scope: String,
    resource: String,
}

impl AuthorizeParams {
    fn from_map(map: &BTreeMap<String, String>) -> Self {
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

    fn binding_hash(&self) -> String {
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

enum AuthorizeValidation {
    Valid(ResolvedClient),
    Fatal(String),
    RedirectError { error: String, description: String },
}

fn resolve_oauth_state_path(oauth: Option<&OAuth21Config>, data_dir: &Path) -> PathBuf {
    let Some(cfg) = oauth else {
        return data_dir.join("oauth_state.json");
    };
    let raw = &cfg.state_file;
    if raw.is_absolute() {
        return raw.clone();
    }
    let normalized_str = raw.to_string_lossy();
    if normalized_str == "./data/oauth-state.json" || normalized_str == "data/oauth-state.json" {
        return data_dir.join("oauth_state.json");
    }
    if let Ok(stripped) = raw.strip_prefix("./data") {
        return data_dir.join(stripped);
    }
    if let Ok(stripped) = raw.strip_prefix("data") {
        return data_dir.join(stripped);
    }
    data_dir.join(raw)
}

fn build_jwks_http_client(proxy_url: Option<&str>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(format!("cardo/{}", cardo_core::CARDO_VERSION));
    if let Some(proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        builder = builder.proxy(reqwest::Proxy::all(proxy).context("invalid amp_jwt proxy_url")?);
    }
    builder.build().context("failed building JWKS HTTP client")
}

fn parse_jwks_json(jwks_json: &str) -> Result<Vec<CachedJwkKey>> {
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

fn normalize_base_url(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw.trim()).context("invalid oauth21 public_base_url")?;
    let origin = parsed.origin().ascii_serialization();
    let clean_path = parsed.path().trim_end_matches('/');
    if clean_path.is_empty() || clean_path == "/" {
        Ok(origin)
    } else {
        Ok(format!("{origin}{clean_path}"))
    }
}

fn parse_bearer_token(header: &str) -> Option<String> {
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

fn route_matches_prefix(path: &str, allowed: &str) -> bool {
    let norm_allowed = normalize_route_path(allowed);
    if norm_allowed == "/" {
        return true;
    }
    path == norm_allowed
        || (path.starts_with(&norm_allowed)
            && path.as_bytes().get(norm_allowed.len()) == Some(&b'/'))
}

fn resource_matches_audience(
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

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

fn is_allowed_redirect_uri(uri: &str) -> bool {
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

fn validate_client_redirect(client: &ResolvedClient, candidate: &str) -> bool {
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

fn is_valid_pkce_challenge(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_pkce_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn random_base64url(len_bytes: usize) -> String {
    let mut buf = vec![0u8; len_bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    base64url_encode(&buf)
}

fn hmac_sha256_b64url(secret: &[u8], payload: &[u8]) -> Result<String> {
    let mut mac =
        HmacSha256::new_from_slice(secret).context("failed initializing CSRF HMAC key")?;
    mac.update(payload);
    Ok(base64url_encode(&mac.finalize().into_bytes()))
}

fn header_value_ci<'a>(headers: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn parse_urlencoded(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        out.insert(k.into_owned(), v.into_owned());
    }
    out
}

fn percent_decode_plus(raw: &str) -> String {
    let fake_qs = format!("v={raw}");
    url::form_urlencoded::parse(fake_qs.as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| raw.to_string())
}

fn parse_request_params(content_type: &str, body: &[u8]) -> Result<BTreeMap<String, String>> {
    if content_type
        .to_ascii_lowercase()
        .contains("application/json")
    {
        let obj: serde_json::Value =
            serde_json::from_slice(body).context("invalid JSON request body")?;
        let mut out = BTreeMap::new();
        if let Some(map) = obj.as_object() {
            for (k, v) in map {
                if let Some(s) = v.as_str() {
                    out.insert(k.clone(), s.to_string());
                }
            }
        }
        return Ok(out);
    }
    let raw = std::str::from_utf8(body).context("invalid UTF-8 form body")?;
    Ok(parse_urlencoded(raw))
}

fn build_redirect_uri(redirect_uri: &str, pairs: &[(&str, &str)]) -> Result<String> {
    let mut url = Url::parse(redirect_uri).context("invalid redirect_uri")?;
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

fn cors_headers() -> BTreeMap<String, String> {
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

fn cors_no_content() -> OAuthHttpResponse {
    OAuthHttpResponse {
        status: 204,
        content_type: "text/plain; charset=utf-8".to_string(),
        headers: cors_headers(),
        body: String::new(),
    }
}

fn json_response(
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

fn html_response(status: u16, body: String) -> OAuthHttpResponse {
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

fn redirect_response(location: &str) -> OAuthHttpResponse {
    OAuthHttpResponse {
        status: 302,
        content_type: "text/plain; charset=utf-8".to_string(),
        headers: BTreeMap::from([
            ("location".to_string(), location.to_string()),
            ("cache-control".to_string(), "no-store".to_string()),
            ("pragma".to_string(), "no-cache".to_string()),
        ]),
        body: String::new(),
    }
}

fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn render_error_page(title: &str, detail: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{}</title></head><body><h1>{}</h1><p>{}</p></body></html>",
        escape_html(title),
        escape_html(title),
        escape_html(detail)
    )
}

fn render_consent_page(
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
    use crate::vault_ref::DefaultVaultRef;
    use cardo_core::config::{SecretRef, StaticBearerClient, VaultConfig};
    use cardo_core::crypto::verify_mode_0600;
    use cardo_core::module::SlotKind;
    use jsonwebtoken::{EncodingKey, Header, encode};

    fn test_manifest(slot: SlotKind, caps: Vec<Capability>) -> ModuleManifest {
        ModuleManifest {
            id: format!("cardo.test.{}", slot.as_str()),
            version: "0.1.0".to_string(),
            slot,
            sha256: sha256_hex(slot.as_str().as_bytes()),
            ed25519_sig: String::new(),
            capabilities: caps,
            description: "test".to_string(),
            builtin: true,
        }
    }

    fn make_profile(id: &str, path: &str) -> McpProfileConfig {
        McpProfileConfig {
            id: id.to_string(),
            path: path.to_string(),
            upstream_id: "up".to_string(),
            auth_scheme: "oauth21".to_string(),
            read_only: true,
            allow_tools: Vec::new(),
            deny_tools: Vec::new(),
            write_tool_prefixes: Vec::new(),
            strip_headers: Vec::new(),
            inject_headers: BTreeMap::new(),
            max_response_bytes: Some(65536),
            rate_limit_rpm: None,
            resource_name: Some(format!("Resource {id}")),
            scopes: vec!["mcp:tools".to_string(), format!("mcp:{id}")],
        }
    }

    fn encode_der_len(len: usize, out: &mut Vec<u8>) {
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
    }

    fn encode_der_int(unsigned_be: &[u8], out: &mut Vec<u8>) {
        let trimmed = unsigned_be
            .iter()
            .position(|&b| b != 0)
            .map(|i| &unsigned_be[i..])
            .unwrap_or(&[0]);
        let needs_pad = (trimmed[0] & 0x80) != 0;
        out.push(0x02);
        encode_der_len(trimmed.len() + usize::from(needs_pad), out);
        if needs_pad {
            out.push(0x00);
        }
        out.extend_from_slice(trimmed);
    }

    /// Synthetic unit-test-only 2048-bit RSA keypair assembled into PKCS#1 DER
    /// at runtime (zero PEM blocks in source) for deterministic offline RS256 + JWKS testing.
    fn synthetic_test_rsa_key() -> (EncodingKey, String) {
        let n = "0OnyXs-9xSsoROjNb7CgbYyc_ZLHvkDLU02XnWi3reVwJgF7H0igPcN4M0jzls7eO8NfVKO6ONLNAc9jIu4s3SvHNItKxP7atZ6zwIcbib705IMOybswemp3obwqnrO4LolQE0GBuqlNxnxryKlzuJja5Cep3ac-f-vC1oXYJ0wIR5HEVJmWk0dsxZH44X6iFr4f_5UyMMl4dHutR2mr7zO9HTkT7Lo-wdB-ws44I7qNUsevpM9QJOd7TSoTEX82ZvrW0nxZy1dtTNaww5-5FFzgIRkGGKU9PfnPFJ3MQDAcl09nVnwkMUEuiWYLvDoO2n9PLDurVjZnSKRi2VYe0w";
        let e = "AQAB";
        let d = "Tn4vzdaw3vVlpmpv0ZCj3jUwQQfWm5F9s3laR06ygJhNiEITMABaEIqyTVaSCy4DiqHP3h28GKB_XTg978BcQ-cwa_oP6C83HnkX4XUB8EG6gmcJddsqjjwVYcOwobs1rupxlyKMKwV0juhtmNGuBIQN7h5G8NxnG6oJpQ9Z1P1KjPcGSdwPiAfJ0J-Uwiu_BqcZnw8rE9HUYt6Pbns4cQoJpUcSF_OxYjzEgqH77gPtOqkafb3sUKs5JNfEyL69SeIyryXawrflHg48aMUHlzsFNue8iSoati0iFfflpPVDpLPj7lW_hVqCXLsXHOEnBNozLVU-jKPIqX0kLhscLQ";
        let p = "900lyo48UkpFl13CqoS6hbQ9UHtXV8fvgIXfMVmv61Wz4pICX2ZT6AedjEt-U-PPWh2aqWnc0H5r5MEf-rsZWxJPWlwN5kVMrQ-pi_tm4eV-iYsB8ZOfHkMRdohXiybgGElURLaJsTZUA5j6CxWBEd-45pOcVsVBEtij5agGcH8";
        let q = "2EMids4kfKuIO1GekCDjDzafhOy5YkGq7_ytqp_X4eWqORZCqZ5nCCftlXWYwV0ub_Q4RuyuyQCcOZCJb6h9LQk_gbWUb6PE9eAaQOOiG3hi_8KVMkaQpsROcVUS8i9pU4Lg30NXyo39p4ohaKSun7Y-ZnrqPSYv7_enOj3HZ60";
        let dp = "4GdsDILG7_EfdvwIogzw6FSmcrqJhkkR5nEUF8cHoCfTpJvTdVf4eYs3hlAW4O7OgDpu1p4OVk7xftFUQIO4vXA--4Kexj5KFpwowLIvKHrEOPEfoWPQNnirhwCvV8C-Bqu7wOJWzay7zcvp0VcBGQQG14xIiGBT7VMSXln7Bec";
        let dq = "oYz9KNzzesI0wYNGPQqkM9AtOAIStmixxhbusMA5Z8HF-GE9qTHwa7JQE89GLmRqdS1uAOV76CFxkrr7QBMQd10qOL4pRYCEeNxRIFor1fOHmOGFzInUMxAAPT89KPfr6XuieoX3BhQuAUL5lA85d4uPb8SwSL_HHa7WGHbgB_0";
        let qi = "q_qGI6pROZgVG53L2OPFvb-qcXQnXyg6BGFjq-kTqB2Ecdx7_VhEqVK3IIF3bxI0qrJ8Bnr08mH5mIXA90PsqWzP6akp1NpeGD9VhuQPIWjKvMHR_hQzdwuu4LS-lj0bHTWUYUcxz48f-6BX1yWAinmKjVmKaAWOSXa6GWI0EZU";

        let mut seq_body = Vec::new();
        encode_der_int(&[0], &mut seq_body); // version = 0
        for comp in [n, e, d, p, q, dp, dq, qi] {
            let bytes = base64url_decode(comp).unwrap();
            encode_der_int(&bytes, &mut seq_body);
        }
        let mut der = Vec::new();
        der.push(0x30); // SEQUENCE
        encode_der_len(seq_body.len(), &mut der);
        der.extend_from_slice(&seq_body);

        let jwks = serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "kid": "test-rsa-key-1",
                "use": "sig",
                "alg": "RS256",
                "n": n,
                "e": e,
            }]
        })
        .to_string();

        (EncodingKey::from_rsa_der(&der), jwks)
    }

    fn extract_hidden_input(html: &str, name: &str) -> String {
        let needle = format!("name=\"{name}\" value=\"");
        let start = html.find(&needle).expect("hidden input missing") + needle.len();
        let rest = &html[start..];
        let end = rest.find('"').expect("closing quote missing");
        rest[..end].to_string()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn oauth21_full_pkce_dcr_refresh_rotation_and_rfc8707_isolation() {
        let dir = tempfile::tempdir().unwrap();
        let pass_file = dir.path().join("pass.key");
        let jwt_file = dir.path().join("jwt.key");
        let csrf_file = dir.path().join("csrf.key");
        let admin_file = dir.path().join("admin.key");
        let bearer_file = dir.path().join("bearer.key");
        write_file_0600(&pass_file, b"owner-test-passphrase-01").unwrap();
        write_file_0600(&jwt_file, b"oauth-jwt-hmac-test-secret-0123456789").unwrap();
        write_file_0600(&csrf_file, b"oauth-csrf-hmac-test-secret-0123456789").unwrap();
        write_file_0600(&admin_file, b"admin-secret-token-001").unwrap();
        write_file_0600(&bearer_file, b"static-client-bearer-001").unwrap();

        let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
            test_manifest(
                SlotKind::VaultRef,
                vec![Capability::ReadConfig, Capability::ReadSecretsRef],
            ),
            VaultConfig::default(),
        ));

        let cfg = IdentityConfig {
            admin_session_secret: Some(SecretRef::new(format!("file:{}", admin_file.display()))),
            admin_bearer_token: Some(SecretRef::new(format!("file:{}", admin_file.display()))),
            probe_hmac_secret: None,
            probe_replay_window_secs: 300,
            amp_jwt: Some(AmpJwtConfig {
                enabled: true,
                issuer: "https://auth.example.com/workload-identity".to_string(),
                jwks_url: "https://auth.example.com/workload-identity/jwks.json".to_string(),
                audience: "https://mem.cardo.example".to_string(),
                allowed_subjects: vec!["user_example_01".to_string()],
                required_token_use: Some("mcp".to_string()),
                proxy_url: None,
                clock_skew_secs: 30,
            }),
            oauth21: Some(OAuth21Config {
                enabled: true,
                public_base_url: "https://mem.cardo.example".to_string(),
                passphrase_ref: SecretRef::new(format!("file:{}", pass_file.display())),
                jwt_secret_ref: SecretRef::new(format!("file:{}", jwt_file.display())),
                csrf_secret_ref: SecretRef::new(format!("file:{}", csrf_file.display())),
                static_client_id: None,
                static_client_secret_ref: None,
                allowed_scopes: vec![
                    "mcp:tools".to_string(),
                    "mcp:nmem".to_string(),
                    "mcp:ov".to_string(),
                ],
                access_token_ttl_secs: 3600,
                refresh_token_ttl_days: 30,
                state_file: PathBuf::from("./data/oauth-state.json"),
            }),
            static_bearers: vec![StaticBearerClient {
                id: "cli-reader".to_string(),
                token_ref: SecretRef::new(format!("file:{}", bearer_file.display())),
                scopes: vec!["mcp:tools".to_string()],
                allowed_routes: vec!["/mcp/nmem/ro".to_string()],
            }],
        };

        let profiles = vec![
            make_profile("nmem", "/mcp/nmem/ro"),
            make_profile("ov", "/mcp/ov/ro"),
        ];
        let id = DefaultIdentity::new(
            test_manifest(
                SlotKind::Identity,
                vec![Capability::ReadConfig, Capability::ReadSecretsRef],
            ),
            cfg,
            profiles,
            dir.path().to_path_buf(),
            vault,
        );

        let empty_hdrs = BTreeMap::new();

        // 1. RFC 8414 & RFC 9728 metadata
        let as_meta = id
            .handle_oauth_endpoint(
                "GET",
                "/.well-known/oauth-authorization-server",
                None,
                &empty_hdrs,
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(as_meta.status, 200);
        let as_json: serde_json::Value = serde_json::from_str(&as_meta.body).unwrap();
        assert_eq!(as_json["issuer"], "https://mem.cardo.example");
        assert_eq!(
            as_json["code_challenge_methods_supported"],
            serde_json::json!(["S256"])
        );

        let pr_meta = id
            .handle_oauth_endpoint(
                "GET",
                "/.well-known/oauth-protected-resource/mcp/nmem/ro",
                None,
                &empty_hdrs,
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pr_meta.status, 200);
        let pr_json: serde_json::Value = serde_json::from_str(&pr_meta.body).unwrap();
        assert_eq!(pr_json["resource"], "https://mem.cardo.example/mcp/nmem/ro");
        assert_eq!(
            pr_json["authorization_servers"],
            serde_json::json!(["https://mem.cardo.example"])
        );

        // Unknown subpath returns 404
        let unknown_pr = id
            .handle_oauth_endpoint(
                "GET",
                "/.well-known/oauth-protected-resource/mcp/does-not-exist",
                None,
                &empty_hdrs,
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unknown_pr.status, 404);

        // 2. RFC 7591 Dynamic Client Registration
        let dcr_body = serde_json::json!({
            "client_name": "Test Agent Client",
            "redirect_uris": ["http://127.0.0.1:8765/callback"],
            "token_endpoint_auth_method": "none"
        })
        .to_string();
        let dcr_resp = id
            .handle_oauth_endpoint(
                "POST",
                "/oauth/register",
                None,
                &empty_hdrs,
                dcr_body.as_bytes(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dcr_resp.status, 201);
        let dcr_json: serde_json::Value = serde_json::from_str(&dcr_resp.body).unwrap();
        let client_id = dcr_json["client_id"].as_str().unwrap().to_string();

        // State file persisted under data_dir/oauth_state.json with 0600 mode
        let state_path = dir.path().join("oauth_state.json");
        assert!(state_path.exists());
        verify_mode_0600(&state_path).unwrap();

        // 3. GET /oauth/authorize with PKCE S256 & RFC 8707 resource A
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-test-verifier";
        let challenge = pkce_s256_challenge(verifier);
        let resource_a = "https://mem.cardo.example/mcp/nmem/ro";
        let resource_b = "https://mem.cardo.example/mcp/ov/ro";
        let qs = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", "http://127.0.0.1:8765/callback")
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", "st-123")
            .append_pair("scope", "mcp:tools mcp:nmem")
            .append_pair("resource", resource_a)
            .finish();

        let consent = id
            .handle_oauth_endpoint("GET", "/oauth/authorize", Some(&qs), &empty_hdrs, &[])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(consent.status, 200);
        let csrf = extract_hidden_input(&consent.body, "csrf_token");

        // Wrong passphrase -> 403
        let bad_post = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf_token", &csrf)
            .append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", "http://127.0.0.1:8765/callback")
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", "st-123")
            .append_pair("scope", "mcp:tools mcp:nmem")
            .append_pair("resource", resource_a)
            .append_pair("passphrase", "wrong-pass")
            .append_pair("decision", "approve")
            .finish();
        let form_hdrs = BTreeMap::from([(
            "content-type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )]);
        let bad_authz = id
            .handle_oauth_endpoint(
                "POST",
                "/oauth/authorize",
                None,
                &form_hdrs,
                bad_post.as_bytes(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bad_authz.status, 403);

        // Correct passphrase -> 302 redirect with code, state, and RFC 9207 iss
        let good_post = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf_token", &csrf)
            .append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", "http://127.0.0.1:8765/callback")
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", "st-123")
            .append_pair("scope", "mcp:tools mcp:nmem")
            .append_pair("resource", resource_a)
            .append_pair("passphrase", "owner-test-passphrase-01")
            .append_pair("decision", "approve")
            .finish();
        let ok_authz = id
            .handle_oauth_endpoint(
                "POST",
                "/oauth/authorize",
                None,
                &form_hdrs,
                good_post.as_bytes(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ok_authz.status, 302);
        let loc = ok_authz.headers.get("location").unwrap();
        let loc_url = Url::parse(loc).unwrap();
        let qp: BTreeMap<String, String> = loc_url.query_pairs().into_owned().collect();
        assert_eq!(qp.get("state").map(String::as_str), Some("st-123"));
        assert_eq!(
            qp.get("iss").map(String::as_str),
            Some("https://mem.cardo.example")
        );
        let code = qp.get("code").unwrap().clone();

        // 4. POST /oauth/token with PKCE S256
        let token_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", &client_id)
            .append_pair("code", &code)
            .append_pair("redirect_uri", "http://127.0.0.1:8765/callback")
            .append_pair("code_verifier", verifier)
            .append_pair("resource", resource_a)
            .finish();
        let tok_resp = id
            .handle_oauth_endpoint(
                "POST",
                "/oauth/token",
                None,
                &form_hdrs,
                token_form.as_bytes(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tok_resp.status, 200);
        let tok_json: serde_json::Value = serde_json::from_str(&tok_resp.body).unwrap();
        let access_1 = tok_json["access_token"].as_str().unwrap().to_string();
        let refresh_1 = tok_json["refresh_token"].as_str().unwrap().to_string();

        // Single-use auth code replay rejected
        let replay_code = id
            .handle_oauth_endpoint(
                "POST",
                "/oauth/token",
                None,
                &form_hdrs,
                token_form.as_bytes(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(replay_code.status, 400);

        // 5. Strict RFC 8707 resource isolation: token for resource A passes on A, fails 401 on B!
        let auth_a = id
            .authenticate(&AuthRequest {
                method: "POST".to_string(),
                path: "/mcp/nmem/ro".to_string(),
                authorization: Some(format!("Bearer {access_1}")),
                headers: BTreeMap::new(),
                required_scheme: Some("oauth21".to_string()),
                resource_uri: Some(resource_a.to_string()),
            })
            .await
            .unwrap();
        assert_eq!(auth_a.scheme, AuthScheme::OAuth21);
        assert_eq!(auth_a.audience.as_deref(), Some(resource_a));

        let err_b = id
            .authenticate(&AuthRequest {
                method: "POST".to_string(),
                path: "/mcp/ov/ro".to_string(),
                authorization: Some(format!("Bearer {access_1}")),
                headers: BTreeMap::new(),
                required_scheme: Some("oauth21".to_string()),
                resource_uri: Some(resource_b.to_string()),
            })
            .await
            .unwrap_err();
        assert_eq!(err_b.http_status(), 401);
        assert!(
            err_b
                .www_authenticate()
                .unwrap()
                .contains("resource_metadata=\"https://mem.cardo.example/.well-known/oauth-protected-resource/mcp/ov/ro\"")
        );

        // 6. Strict single-use refresh_token rotation + reuse revocation
        let refresh_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "refresh_token")
            .append_pair("client_id", &client_id)
            .append_pair("refresh_token", &refresh_1)
            .finish();
        let rot_resp = id
            .handle_oauth_endpoint(
                "POST",
                "/oauth/token",
                None,
                &form_hdrs,
                refresh_form.as_bytes(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rot_resp.status, 200);
        let rot_json: serde_json::Value = serde_json::from_str(&rot_resp.body).unwrap();
        let access_2 = rot_json["access_token"].as_str().unwrap().to_string();
        let refresh_2 = rot_json["refresh_token"].as_str().unwrap().to_string();
        assert_ne!(refresh_2, refresh_1);
        assert_ne!(access_2, access_1);

        // Replaying old refresh_1 MUST fail 400 invalid_grant AND revoke the family!
        let reuse_resp = id
            .handle_oauth_endpoint(
                "POST",
                "/oauth/token",
                None,
                &form_hdrs,
                refresh_form.as_bytes(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reuse_resp.status, 400);

        // Because refresh_1 reuse revoked the token family, access_2 is now invalid too!
        let revoked_check = id
            .authenticate(&AuthRequest {
                method: "POST".to_string(),
                path: "/mcp/nmem/ro".to_string(),
                authorization: Some(format!("Bearer {access_2}")),
                headers: BTreeMap::new(),
                required_scheme: Some("oauth21".to_string()),
                resource_uri: Some(resource_a.to_string()),
            })
            .await;
        assert!(revoked_check.is_err());

        // 7. Amp JWT RS256 + injected JWKS + Dual 401 Isolation
        let (rsa_enc, jwks_json) = synthetic_test_rsa_key();
        id.inject_amp_jwks_json(&jwks_json).unwrap();

        let now = Utc::now().timestamp() as u64;
        let claims = serde_json::json!({
            "iss": "https://auth.example.com/workload-identity",
            "sub": "svc-amp",
            "user_id": "user_example_01",
            "aud": "https://mem.cardo.example",
            "token_use": "mcp",
            "iat": now - 5,
            "exp": now + 300,
        });
        let mut hdr = Header::new(Algorithm::RS256);
        hdr.kid = Some("test-rsa-key-1".to_string());
        let amp_jwt = encode(&hdr, &claims, &rsa_enc).unwrap();

        let amp_principal = id
            .authenticate(&AuthRequest {
                method: "POST".to_string(),
                path: "/mcp/nmem/ro".to_string(),
                authorization: Some(format!("Bearer {amp_jwt}")),
                headers: BTreeMap::new(),
                required_scheme: Some("amp_jwt".to_string()),
                resource_uri: None,
            })
            .await
            .unwrap();
        assert_eq!(amp_principal.scheme, AuthScheme::AmpJwt);
        assert_eq!(amp_principal.subject, "user_example_01");

        // Dual 401 isolation: Amp JWT rejected on oauth21 endpoint, static bearer rejected on admin
        let cross_err = id
            .authenticate(&AuthRequest {
                method: "POST".to_string(),
                path: "/mcp/ov/ro".to_string(),
                authorization: Some(format!("Bearer {amp_jwt}")),
                headers: BTreeMap::new(),
                required_scheme: Some("oauth21".to_string()),
                resource_uri: Some(resource_b.to_string()),
            })
            .await
            .unwrap_err();
        assert_eq!(cross_err.http_status(), 401);

        // 8. Static Bearer route ACL + Admin Bearer isolation
        let sb_ok = id
            .authenticate(&AuthRequest {
                method: "POST".to_string(),
                path: "/mcp/nmem/ro".to_string(),
                authorization: Some("Bearer static-client-bearer-001".to_string()),
                headers: BTreeMap::new(),
                required_scheme: Some("static_bearer".to_string()),
                resource_uri: None,
            })
            .await
            .unwrap();
        assert_eq!(sb_ok.scheme, AuthScheme::StaticBearer);

        let sb_forbidden = id
            .authenticate(&AuthRequest {
                method: "POST".to_string(),
                path: "/mcp/ov/ro".to_string(),
                authorization: Some("Bearer static-client-bearer-001".to_string()),
                headers: BTreeMap::new(),
                required_scheme: Some("static_bearer".to_string()),
                resource_uri: None,
            })
            .await
            .unwrap_err();
        assert_eq!(sb_forbidden.http_status(), 403);

        let admin_ok = id
            .authenticate(&AuthRequest {
                method: "POST".to_string(),
                path: "/cardo/mcp".to_string(),
                authorization: Some("Bearer admin-secret-token-001".to_string()),
                headers: BTreeMap::new(),
                required_scheme: Some("admin_bearer".to_string()),
                resource_uri: None,
            })
            .await
            .unwrap();
        assert_eq!(admin_ok.scheme, AuthScheme::AdminSession);

        let non_admin_err = id
            .authenticate(&AuthRequest {
                method: "POST".to_string(),
                path: "/cardo/mcp".to_string(),
                authorization: Some("Bearer static-client-bearer-001".to_string()),
                headers: BTreeMap::new(),
                required_scheme: Some("admin_bearer".to_string()),
                resource_uri: None,
            })
            .await
            .unwrap_err();
        assert_eq!(non_admin_err.http_status(), 401);

        // 9. Admin session via X-Cardo-Session and Cookie
        let sess_ok = id
            .authenticate(&AuthRequest {
                method: "GET".to_string(),
                path: "/api/hub".to_string(),
                authorization: None,
                headers: BTreeMap::from([(
                    "Cookie".to_string(),
                    "cardo_session=admin-secret-token-001".to_string(),
                )]),
                required_scheme: Some("admin_session".to_string()),
                resource_uri: None,
            })
            .await
            .unwrap();
        assert_eq!(sess_ok.scheme, AuthScheme::AdminSession);

        // 10. Amp JWT negative checks: wrong audience, wrong token_use, disallowed subject, HS256 downgrade
        let bad_aud_claims = serde_json::json!({
            "iss": "https://auth.example.com/workload-identity",
            "sub": "user_example_01",
            "aud": "https://other.cardo.example",
            "token_use": "mcp",
            "iat": now - 5,
            "exp": now + 300,
        });
        let bad_aud_jwt = encode(&hdr, &bad_aud_claims, &rsa_enc).unwrap();
        assert_eq!(
            id.authenticate(&AuthRequest {
                method: "POST".to_string(),
                path: "/mcp/nmem/ro".to_string(),
                authorization: Some(format!("Bearer {bad_aud_jwt}")),
                headers: BTreeMap::new(),
                required_scheme: Some("amp_jwt".to_string()),
                resource_uri: None,
            })
            .await
            .unwrap_err()
            .http_status(),
            401
        );

        let wrong_sub_claims = serde_json::json!({
            "iss": "https://auth.example.com/workload-identity",
            "sub": "user_unauthorized_99",
            "aud": "https://mem.cardo.example",
            "token_use": "mcp",
            "iat": now - 5,
            "exp": now + 300,
        });
        let wrong_sub_jwt = encode(&hdr, &wrong_sub_claims, &rsa_enc).unwrap();
        assert_eq!(
            id.authenticate(&AuthRequest {
                method: "POST".to_string(),
                path: "/mcp/nmem/ro".to_string(),
                authorization: Some(format!("Bearer {wrong_sub_jwt}")),
                headers: BTreeMap::new(),
                required_scheme: Some("amp_jwt".to_string()),
                resource_uri: None,
            })
            .await
            .unwrap_err()
            .http_status(),
            403
        );

        let hs256_jwt = encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(b"attacker-hmac-key"),
        )
        .unwrap();
        assert_eq!(
            id.authenticate(&AuthRequest {
                method: "POST".to_string(),
                path: "/mcp/nmem/ro".to_string(),
                authorization: Some(format!("Bearer {hs256_jwt}")),
                headers: BTreeMap::new(),
                required_scheme: Some("amp_jwt".to_string()),
                resource_uri: None,
            })
            .await
            .unwrap_err()
            .http_status(),
            401
        );

        // 11. OAuth 2.1 negative checks: RFC 8414 subpath, tampered CSRF (403), deny decision (302 access_denied),
        //     and confidential DCR client with client_secret_basic + wrong PKCE verifier (400).
        let as_sub = id
            .handle_oauth_endpoint(
                "GET",
                "/.well-known/oauth-authorization-server/mcp/nmem/ro",
                None,
                &empty_hdrs,
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(as_sub.status, 200);

        let bad_csrf_post = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf_token", "forged.signature")
            .append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", "http://127.0.0.1:8765/callback")
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", "st-csrf")
            .append_pair("resource", resource_a)
            .append_pair("passphrase", "owner-test-passphrase-01")
            .append_pair("decision", "approve")
            .finish();
        let csrf_resp = id
            .handle_oauth_endpoint(
                "POST",
                "/oauth/authorize",
                None,
                &form_hdrs,
                bad_csrf_post.as_bytes(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(csrf_resp.status, 403);

        let deny_post = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf_token", &csrf)
            .append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", "http://127.0.0.1:8765/callback")
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", "st-123")
            .append_pair("scope", "mcp:tools mcp:nmem")
            .append_pair("resource", resource_a)
            .append_pair("decision", "deny")
            .finish();
        let deny_resp = id
            .handle_oauth_endpoint(
                "POST",
                "/oauth/authorize",
                None,
                &form_hdrs,
                deny_post.as_bytes(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(deny_resp.status, 302);
        assert!(
            deny_resp
                .headers
                .get("location")
                .unwrap()
                .contains("error=access_denied")
        );

        let conf_dcr_body = serde_json::json!({
            "client_name": "Confidential Client",
            "redirect_uris": ["https://client.example.com/cb"],
            "token_endpoint_auth_method": "client_secret_basic"
        })
        .to_string();
        let conf_dcr = id
            .handle_oauth_endpoint(
                "POST",
                "/oauth/register",
                None,
                &empty_hdrs,
                conf_dcr_body.as_bytes(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(conf_dcr.status, 201);
        let conf_json: serde_json::Value = serde_json::from_str(&conf_dcr.body).unwrap();
        let conf_id = conf_json["client_id"].as_str().unwrap();
        let conf_sec = conf_json["client_secret"].as_str().unwrap();

        let conf_authz = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", conf_id)
            .append_pair("redirect_uri", "https://client.example.com/cb")
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("passphrase", "owner-test-passphrase-01")
            .append_pair("decision", "approve")
            .finish();
        let conf_redir = id
            .handle_oauth_endpoint(
                "POST",
                "/oauth/authorize",
                None,
                &form_hdrs,
                conf_authz.as_bytes(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(conf_redir.status, 302);
        let conf_url = Url::parse(conf_redir.headers.get("location").unwrap()).unwrap();
        let conf_code = conf_url
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();

        let basic_auth = BASE64_STD.encode(format!("{conf_id}:{conf_sec}"));
        let basic_hdrs = BTreeMap::from([
            ("authorization".to_string(), format!("Basic {basic_auth}")),
            (
                "content-type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ),
        ]);
        let bad_pkce_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &conf_code)
            .append_pair("redirect_uri", "https://client.example.com/cb")
            .append_pair(
                "code_verifier",
                "wrong-verifier-value-that-is-at-least-43-characters-long",
            )
            .finish();
        let bad_pkce_resp = id
            .handle_oauth_endpoint(
                "POST",
                "/oauth/token",
                None,
                &basic_hdrs,
                bad_pkce_form.as_bytes(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bad_pkce_resp.status, 400);
    }
}
