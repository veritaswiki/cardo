//! 乾 (`IdentitySlot`) — Unified authentication pipeline & OAuth 2.1 server:
//! - Static Bearer auth (constant-time via `VaultRefSlot`)
//! - Admin Bearer & Admin Session auth (`/api/*`, `/cardo/mcp`)
//! - Amp Workload-Identity JWT verification (RS256 via `jsonwebtoken`, JWKS
//!   remote fetch + TTL cache + proxy + offline injectable JWKS)
//! - Complete OAuth 2.1 server (RFC 9728/8414/7591/8707/9207, PKCE S256,
//!   single-use refresh rotation, `0600` persistence under `data_dir/oauth-state.json`)
//!
//! Security invariant: NEVER log passphrases, tokens, authorization codes,
//! code_verifiers, client_secrets, or raw claims.

mod admin_bearer;
mod amp_jwt;
mod oauth_http;
mod oauth_server;
mod oauth_store;
#[cfg(test)]
mod tests;

use amp_jwt::JwksCache;
use anyhow::Result;
use async_trait::async_trait;
use cardo_core::config::{
    AuthSchemeRequirement, IdentityConfig, McpProfileConfig, OAuth21Config, normalize_route_path,
};
use cardo_core::module::{
    AuthError, AuthPrincipal, AuthRequest, AuthScheme, Capability, CapabilityGuard, IdentitySlot,
    ModuleManifest, OAuthHttpResponse, SandboxGuard, SlotHealth, VaultRefSlot,
};
use cardo_core::update::build_http_client;
use oauth_http::normalize_base_url;
use oauth_store::{AuthCodeRecord, OAuthStateStore, resolve_oauth_state_path};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

pub(super) const AUTH_CODE_TTL_MS: i64 = 120 * 1000; // 120s one-time auth code
pub(super) const CSRF_TTL_MS: i64 = 10 * 60 * 1000; // 10m consent form CSRF window
pub(super) const MAX_DCR_CLIENTS: usize = 100;
pub(super) const MAX_PENDING_CODES: usize = 500;
pub(super) const MAX_OAUTH_BODY_BYTES: usize = 32 * 1024;
pub(super) const JWKS_CACHE_TTL_SECS: u64 = 3600;
pub(super) const JWKS_REFRESH_COOLDOWN_SECS: u64 = 30;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum AudienceClaim {
    Single(String),
    Many(Vec<String>),
}

impl AudienceClaim {
    pub(super) fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(s) => s == expected,
            Self::Many(list) => list.iter().any(|s| s == expected),
        }
    }

    pub(super) fn first(&self) -> Option<String> {
        match self {
            Self::Single(s) => Some(s.clone()),
            Self::Many(list) => list.first().cloned(),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct ProtectedResourceDescriptor {
    resource_uri: String,
    resource_name: String,
    scopes: Vec<String>,
}

/// Builtin 乾 (`IdentitySlot`) implementation: Static Bearer, Admin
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
        let http_client = config.amp_jwt.as_ref().and_then(|amp| {
            build_http_client(
                &format!("cardo/{}", cardo_core::CARDO_VERSION),
                amp.proxy_url.as_deref(),
                Duration::from_secs(15),
                false,
                false,
            )
            .ok()
        });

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

    pub(super) fn oauth_cfg(&self) -> Option<&OAuth21Config> {
        self.config.oauth21.as_ref().filter(|o| o.enabled)
    }

    pub(super) fn oauth_ready(&self) -> bool {
        let Some(cfg) = self.oauth_cfg() else {
            return false;
        };
        self.oauth_base_url.is_some()
            && self.vault.resolve_secret(&cfg.passphrase_ref).is_ok()
            && self.vault.resolve_secret(&cfg.csrf_secret_ref).is_ok()
    }

    pub(super) fn resource_metadata_url_for_path(&self, path: &str) -> Option<String> {
        let base = self.oauth_base_url.as_deref()?;
        let norm = normalize_route_path(path);
        if norm.is_empty() || norm == "/" {
            Some(format!("{base}/.well-known/oauth-protected-resource"))
        } else {
            Some(format!("{base}/.well-known/oauth-protected-resource{norm}"))
        }
    }

    pub(super) fn expected_resource_uri(&self, req: &AuthRequest) -> Option<String> {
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
        match req.required_scheme {
            Some(AuthSchemeRequirement::None) => Ok(AuthPrincipal {
                subject: "anonymous".to_string(),
                scheme: AuthScheme::Anonymous,
                scopes: Vec::new(),
                audience: req.resource_uri.clone(),
                client_id: None,
            }),
            Some(AuthSchemeRequirement::AdminBearer) => self.authenticate_admin(req, false),
            Some(AuthSchemeRequirement::AdminSession) => self.authenticate_admin(req, true),
            Some(AuthSchemeRequirement::StaticBearer) => self.authenticate_static_bearer(req),
            Some(AuthSchemeRequirement::AmpJwt) => self.authenticate_amp_jwt(req).await,
            Some(AuthSchemeRequirement::OAuth21) => self.authenticate_oauth21(req),
            Some(AuthSchemeRequirement::OAuth21OrBearer) => {
                match self.authenticate_static_bearer(req) {
                    Ok(p) => Ok(p),
                    Err(AuthError::Forbidden { reason }) => Err(AuthError::Forbidden { reason }),
                    Err(_) => self.authenticate_oauth21(req),
                }
            }
            None => {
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
