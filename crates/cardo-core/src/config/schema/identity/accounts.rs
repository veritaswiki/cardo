use super::auth_enums::RegistrationMode;
use super::oauth::{ExternalOAuthProviderConfig, OAuth21Config};
use crate::config::secret_ref::SecretRef;
use crate::redact::redact_text;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct AccountsConfig {
    pub enabled: bool,
    pub require_auth: bool,
    pub registration_mode: RegistrationMode,
    pub session_ttl_hours: u64,
    pub cookie_secure: Option<bool>,
    pub public_base_url: Option<String>,
    pub oauth_providers: Vec<ExternalOAuthProviderConfig>,
}

impl Default for AccountsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            require_auth: false,
            registration_mode: RegistrationMode::Open,
            session_ttl_hours: 168,
            cookie_secure: None,
            public_base_url: None,
            oauth_providers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct IdentityConfig {
    pub admin_session_secret: Option<SecretRef>,
    pub admin_bearer_token: Option<SecretRef>,
    pub probe_hmac_secret: Option<SecretRef>,
    pub probe_replay_window_secs: u64,
    pub amp_jwt: Option<AmpJwtConfig>,
    pub oauth21: Option<OAuth21Config>,
    pub static_bearers: Vec<StaticBearerClient>,
    #[serde(default)]
    pub accounts: AccountsConfig,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            admin_session_secret: None,
            admin_bearer_token: None,
            probe_hmac_secret: None,
            probe_replay_window_secs: crate::crypto::DEFAULT_PROBE_REPLAY_WINDOW_SECS,
            amp_jwt: None,
            oauth21: None,
            static_bearers: Vec::new(),
            accounts: AccountsConfig::default(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct AmpJwtConfig {
    pub enabled: bool,
    pub issuer: String,
    pub jwks_url: String,
    pub audience: String,
    pub allowed_subjects: Vec<String>,
    pub required_token_use: Option<String>,
    pub proxy_url: Option<String>,
    pub clock_skew_secs: u64,
}

impl fmt::Debug for AmpJwtConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AmpJwtConfig")
            .field("enabled", &self.enabled)
            .field("issuer", &self.issuer)
            .field("jwks_url", &self.jwks_url)
            .field("audience", &self.audience)
            .field("allowed_subjects", &self.allowed_subjects)
            .field("required_token_use", &self.required_token_use)
            .field("proxy_url", &self.proxy_url.as_deref().map(redact_text))
            .field("clock_skew_secs", &self.clock_skew_secs)
            .finish()
    }
}

impl Default for AmpJwtConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer: "https://auth.cardo.example/workload-identity".to_string(),
            jwks_url: "https://auth.cardo.example/workload-identity/jwks.json".to_string(),
            audience: "https://mem.cardo.example".to_string(),
            allowed_subjects: Vec::new(),
            required_token_use: Some("mcp".to_string()),
            proxy_url: None,
            clock_skew_secs: 30,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct StaticBearerClient {
    pub id: String,
    pub token_ref: SecretRef,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub allowed_routes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct VaultConfig {
    pub enforce_mode_0600: bool,
    pub extra_redact_patterns: Vec<String>,
    pub named_secrets: BTreeMap<String, SecretRef>,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            enforce_mode_0600: true,
            extra_redact_patterns: Vec::new(),
            named_secrets: BTreeMap::new(),
        }
    }
}
