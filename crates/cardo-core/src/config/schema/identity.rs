//! Authentication, OAuth, accounts, identity, and vault configuration schemas.

use super::super::secret_ref::SecretRef;
use anyhow::bail;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

// ---------------------------------------------------------------------------
// Typed Auth & Upstream Auth Enums (Zero Silent String Typo Downgrades)
// ---------------------------------------------------------------------------

/// Authentication requirement for an ingress route, virtual MCP profile, or Control MCP endpoint.
///
/// Unknown strings are strictly rejected at YAML/JSON parse time instead of silently
/// falling back to weaker authentication schemes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthSchemeRequirement {
    #[default]
    #[serde(alias = "anonymous")]
    None,
    #[serde(alias = "bearer")]
    StaticBearer,
    AdminBearer,
    #[serde(alias = "admin")]
    AdminSession,
    AmpJwt,
    #[serde(rename = "oauth21", alias = "oauth")]
    OAuth21,
    #[serde(rename = "oauth21_or_bearer")]
    OAuth21OrBearer,
}

impl AuthSchemeRequirement {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::StaticBearer => "static_bearer",
            Self::AdminBearer => "admin_bearer",
            Self::AdminSession => "admin_session",
            Self::AmpJwt => "amp_jwt",
            Self::OAuth21 => "oauth21",
            Self::OAuth21OrBearer => "oauth21_or_bearer",
        }
    }

    pub const fn is_anonymous(self) -> bool {
        matches!(self, Self::None)
    }
}

impl fmt::Display for AuthSchemeRequirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuthSchemeRequirement {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "anonymous" => Ok(Self::None),
            "static_bearer" | "bearer" => Ok(Self::StaticBearer),
            "admin_bearer" => Ok(Self::AdminBearer),
            "admin_session" | "admin" => Ok(Self::AdminSession),
            "amp_jwt" => Ok(Self::AmpJwt),
            "oauth21" | "oauth" => Ok(Self::OAuth21),
            "oauth21_or_bearer" => Ok(Self::OAuth21OrBearer),
            other => bail!("unknown auth_scheme '{other}'"),
        }
    }
}

/// Outbound credential handling mode for an AI Pipe upstream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamAuthMode {
    #[default]
    #[serde(alias = "strip")]
    None,
    BearerInject,
    HeaderInject,
    Passthrough,
}

impl UpstreamAuthMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::BearerInject => "bearer_inject",
            Self::HeaderInject => "header_inject",
            Self::Passthrough => "passthrough",
        }
    }
}

impl fmt::Display for UpstreamAuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UpstreamAuthMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "strip" => Ok(Self::None),
            "bearer_inject" => Ok(Self::BearerInject),
            "header_inject" => Ok(Self::HeaderInject),
            "passthrough" => Ok(Self::Passthrough),
            other => bail!("unknown upstream auth_mode '{other}'"),
        }
    }
}

/// Builds the outbound upstream authentication header `(name, value)` for `BearerInject`
/// or `HeaderInject` modes. Always prefixes `Bearer ` for `BearerInject` regardless of

// ---------------------------------------------------------------------------
// Declarative Configuration Sections
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationMode {
    #[default]
    Open,
    InviteOnly,
    Disabled,
}

impl RegistrationMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InviteOnly => "invite_only",
            Self::Disabled => "disabled",
        }
    }
}

impl fmt::Display for RegistrationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RegistrationMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "invite_only" => Ok(Self::InviteOnly),
            "disabled" => Ok(Self::Disabled),
            other => bail!("unknown registration_mode '{other}'"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalOAuthKind {
    Google,
    Github,
    Oidc,
}

impl ExternalOAuthKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Github => "github",
            Self::Oidc => "oidc",
        }
    }

    pub const fn default_display_name(self) -> &'static str {
        match self {
            Self::Google => "Google",
            Self::Github => "GitHub",
            Self::Oidc => "OIDC",
        }
    }
}

impl fmt::Display for ExternalOAuthKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ExternalOAuthKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "google" => Ok(Self::Google),
            "github" => Ok(Self::Github),
            "oidc" => Ok(Self::Oidc),
            other => bail!("unknown external oauth provider kind '{other}'"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ExternalOAuthProviderConfig {
    pub id: String,
    pub kind: ExternalOAuthKind,
    #[serde(default)]
    pub display_name: Option<String>,
    pub client_id: String,
    pub client_secret_ref: SecretRef,
    #[serde(default)]
    pub authorize_url: Option<String>,
    #[serde(default)]
    pub token_url: Option<String>,
    #[serde(default)]
    pub userinfo_url: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub proxy_url: Option<String>,
}

impl ExternalOAuthProviderConfig {
    pub const GOOGLE_AUTHORIZE_URL: &'static str = "https://accounts.google.com/o/oauth2/v2/auth";
    pub const GOOGLE_TOKEN_URL: &'static str = "https://oauth2.googleapis.com/token";
    pub const GOOGLE_USERINFO_URL: &'static str =
        "https://openidconnect.googleapis.com/v1/userinfo";

    pub const GITHUB_AUTHORIZE_URL: &'static str = "https://github.com/login/oauth/authorize";
    pub const GITHUB_TOKEN_URL: &'static str = "https://github.com/login/oauth/access_token";
    pub const GITHUB_USERINFO_URL: &'static str = "https://api.github.com/user";

    pub fn resolved_display_name(&self) -> String {
        self.display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| self.kind.default_display_name().to_string())
    }

    pub fn resolved_authorize_url(&self) -> Option<&str> {
        if let Some(url) = self
            .authorize_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(url);
        }
        match self.kind {
            ExternalOAuthKind::Google => Some(Self::GOOGLE_AUTHORIZE_URL),
            ExternalOAuthKind::Github => Some(Self::GITHUB_AUTHORIZE_URL),
            ExternalOAuthKind::Oidc => None,
        }
    }

    pub fn resolved_token_url(&self) -> Option<&str> {
        if let Some(url) = self
            .token_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(url);
        }
        match self.kind {
            ExternalOAuthKind::Google => Some(Self::GOOGLE_TOKEN_URL),
            ExternalOAuthKind::Github => Some(Self::GITHUB_TOKEN_URL),
            ExternalOAuthKind::Oidc => None,
        }
    }

    pub fn resolved_userinfo_url(&self) -> Option<&str> {
        if let Some(url) = self
            .userinfo_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(url);
        }
        match self.kind {
            ExternalOAuthKind::Google => Some(Self::GOOGLE_USERINFO_URL),
            ExternalOAuthKind::Github => Some(Self::GITHUB_USERINFO_URL),
            ExternalOAuthKind::Oidc => None,
        }
    }

    pub fn resolved_scopes(&self) -> Vec<String> {
        let custom: Vec<String> = self
            .scopes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if !custom.is_empty() {
            return custom;
        }
        match self.kind {
            ExternalOAuthKind::Google | ExternalOAuthKind::Oidc => vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ],
            ExternalOAuthKind::Github => {
                vec!["read:user".to_string(), "user:email".to_string()]
            }
        }
    }
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
pub struct OAuth21Config {
    #[serde(default)]
    pub enabled: bool,
    pub public_base_url: String,
    pub passphrase_ref: SecretRef,
    pub jwt_secret_ref: SecretRef,
    pub csrf_secret_ref: SecretRef,
    #[serde(default)]
    pub static_client_id: Option<String>,
    #[serde(default)]
    pub static_client_secret_ref: Option<SecretRef>,
    #[serde(default = "default_oauth_scopes")]
    pub allowed_scopes: Vec<String>,
    #[serde(default = "default_access_token_ttl_secs")]
    pub access_token_ttl_secs: u64,
    #[serde(default = "default_refresh_token_ttl_days")]
    pub refresh_token_ttl_days: u64,
    #[serde(default = "default_oauth_state_file")]
    pub state_file: PathBuf,
}

fn default_oauth_scopes() -> Vec<String> {
    vec![
        "mcp:tools".to_string(),
        "mcp:nmem".to_string(),
        "mcp:ov".to_string(),
    ]
}

fn default_access_token_ttl_secs() -> u64 {
    24 * 60 * 60
}

fn default_refresh_token_ttl_days() -> u64 {
    90
}

fn default_oauth_state_file() -> PathBuf {
    PathBuf::from("./data/oauth-state.json")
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
