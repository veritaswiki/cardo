use crate::config::secret_ref::SecretRef;
use crate::redact::redact_text;
use anyhow::bail;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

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

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

impl fmt::Debug for ExternalOAuthProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalOAuthProviderConfig")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("display_name", &self.display_name)
            .field("client_id", &self.client_id)
            .field("client_secret_ref", &self.client_secret_ref)
            .field("authorize_url", &self.authorize_url)
            .field("token_url", &self.token_url)
            .field("userinfo_url", &self.userinfo_url)
            .field("scopes", &self.scopes)
            .field("proxy_url", &self.proxy_url.as_deref().map(redact_text))
            .finish()
    }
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
