//! Declarative configuration schema, typed auth/upstream enums, defaults,
//! and projection into canonical `Endpoint` and `Policy` core primitives.

use super::secret_ref::SecretRef;
use crate::model::{
    Endpoint, EndpointKind, ExposureKind, HealthStatus, Plane, Policy, TransportKind,
};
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct CardoConfig {
    pub version: u32,
    pub server: ServerConfig,
    pub outbound: OutboundConfig,
    pub identity: IdentityConfig,
    pub vault: VaultConfig,
    pub ingress: IngressConfig,
    pub mesh: MeshConfig,
    pub ai_pipe: AiPipeConfig,
    pub portal: PortalConfig,
    pub ledger: LedgerConfig,
    pub control_mcp: ControlMcpConfig,
    pub update: UpdateConfig,
}

impl Default for CardoConfig {
    fn default() -> Self {
        Self {
            version: 1,
            server: ServerConfig::default(),
            outbound: OutboundConfig::default(),
            identity: IdentityConfig::default(),
            vault: VaultConfig::default(),
            ingress: IngressConfig::default(),
            mesh: MeshConfig::default(),
            ai_pipe: AiPipeConfig::default(),
            portal: PortalConfig::default(),
            ledger: LedgerConfig::default(),
            control_mcp: ControlMcpConfig::default(),
            update: UpdateConfig::default(),
        }
    }
}

/// Deterministic 3-lane outbound routing classification for zero-conflict
/// coexistence with mobile/desktop VPN & proxy clients (e.g. Bettbox/Mihomo/Surge).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundLane {
    /// Lane 1: Loopback (`127.0.0.1`, `::1`, `localhost`) and RFC1918/ULA LAN direct.
    LoopbackOrLan,
    /// Lane 2: Tailscale CGNAT (`100.64.0.0/10`), Tailscale IPv6 (`fd7a:115c:a1e0::/48`),
    /// and configured Tailnet domains (e.g. `.ts.net`).
    Tailnet,
    /// Lane 3: Public internet / external AI upstreams / GitHub Release checks.
    External,
}

impl OutboundLane {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LoopbackOrLan => "loopback_or_lan",
            Self::Tailnet => "tailnet",
            Self::External => "external",
        }
    }
}

/// Declarative 3-lane outbound proxy routing configuration.
///
/// Enables Android Plan-2 coexistence (zero `VpnService`): Cardo binds only to
/// `127.0.0.1` and splits outbound requests deterministically across:
/// - Lane 1 (`LoopbackOrLan`): always direct (`no_proxy`), zero loop risk;
/// - Lane 2 (`Tailnet`): optional loopback SOCKS5/HTTP userspace `tsnet` bridge;
/// - Lane 3 (`External`): optional loopback proxy (e.g. Bettbox/Mihomo `127.0.0.1:7890`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct OutboundConfig {
    /// Optional loopback proxy URL (`socks5h://`, `socks5://`, `http://`, `https://`)
    /// for Lane 3 (`External`) traffic. Restricted to loopback hosts (fail-closed).
    pub external_proxy_url: Option<String>,
    /// Optional loopback proxy URL for Lane 2 (`Tailnet`) traffic (e.g. userspace `tsnet`).
    /// Restricted to loopback hosts (fail-closed).
    pub tailnet_socks_url: Option<String>,
    /// Domain suffixes routed via Lane 2 (`Tailnet`). Defaults to `[".ts.net"]`.
    pub tailnet_domains: Vec<String>,
    /// Domain suffixes always routed via Lane 1 (`LoopbackOrLan`) direct.
    pub bypass_domains: Vec<String>,
}

impl Default for OutboundConfig {
    fn default() -> Self {
        Self {
            external_proxy_url: None,
            tailnet_socks_url: None,
            tailnet_domains: vec![".ts.net".to_string()],
            bypass_domains: vec![".local".to_string(), ".internal".to_string()],
        }
    }
}

fn domain_matches_suffix(host_lower: &str, suffix: &str) -> bool {
    let clean = suffix.trim().to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }
    if let Some(bare) = clean.strip_prefix('.') {
        host_lower == bare || host_lower.ends_with(&clean)
    } else {
        host_lower == clean
            || (host_lower.ends_with(&clean)
                && host_lower
                    .as_bytes()
                    .get(host_lower.len().saturating_sub(clean.len() + 1))
                    == Some(&b'.'))
    }
}

/// Classifies an outbound target URL into one of Cardo's 3 deterministic lanes:
/// `LoopbackOrLan`, `Tailnet`, or `External`.
pub fn classify_outbound_lane(target_url: &str, cfg: &OutboundConfig) -> OutboundLane {
    let Ok(parsed) = url::Url::parse(target_url.trim()) else {
        return OutboundLane::External;
    };
    let Some(raw_host) = parsed.host_str() else {
        return OutboundLane::External;
    };
    let clean = raw_host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host.trim());
    let host_lower = clean.to_ascii_lowercase();

    if let Ok(ip) = host_lower.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                let octets = v4.octets();
                if v4.is_loopback() || v4.is_private() || v4.is_link_local() {
                    OutboundLane::LoopbackOrLan
                } else if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 {
                    OutboundLane::Tailnet
                } else {
                    OutboundLane::External
                }
            }
            std::net::IpAddr::V6(v6) => {
                let seg = v6.segments();
                if v6.is_loopback() || (seg[0] & 0xffc0) == 0xfe80 {
                    OutboundLane::LoopbackOrLan
                } else if seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0 {
                    OutboundLane::Tailnet
                } else if (seg[0] & 0xfe00) == 0xfc00 {
                    OutboundLane::LoopbackOrLan
                } else {
                    OutboundLane::External
                }
            }
        };
    }

    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || cfg
            .bypass_domains
            .iter()
            .any(|s| domain_matches_suffix(&host_lower, s))
    {
        return OutboundLane::LoopbackOrLan;
    }

    if cfg
        .tailnet_domains
        .iter()
        .any(|s| domain_matches_suffix(&host_lower, s))
    {
        return OutboundLane::Tailnet;
    }

    OutboundLane::External
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct ServerConfig {
    pub bind_host: String,
    pub port: u16,
    pub data_dir: PathBuf,
    pub max_request_body_bytes: usize,
    pub drain_timeout_secs: u64,
    pub pulse_channel_capacity: usize,
    #[serde(default = "default_max_inflight_streams")]
    pub max_inflight_streams: usize,
}

fn default_max_inflight_streams() -> usize {
    1024
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_host: "127.0.0.1".to_string(),
            port: 18080,
            data_dir: PathBuf::from("./data"),
            max_request_body_bytes: 4 * 1024 * 1024,
            drain_timeout_secs: 15,
            pulse_channel_capacity: 4096,
            max_inflight_streams: default_max_inflight_streams(),
        }
    }
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct IngressConfig {
    pub primary_domain: String,
    pub dual_track_domains: Vec<String>,
    pub cloudflare_account_id_ref: Option<SecretRef>,
    pub cloudflare_api_token_ref: Option<SecretRef>,
    pub routes: Vec<IngressRouteConfig>,
}

impl Default for IngressConfig {
    fn default() -> Self {
        Self {
            primary_domain: "cardo.example".to_string(),
            dual_track_domains: Vec::new(),
            cloudflare_account_id_ref: None,
            cloudflare_api_token_ref: None,
            routes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IngressRouteConfig {
    pub id: String,
    pub host: String,
    #[serde(default = "default_root_path")]
    pub path_prefix: String,
    #[serde(default)]
    pub exposure: ExposureKind,
    #[serde(default)]
    pub auth_mode: AuthSchemeRequirement,
    pub target_url: String,
    #[serde(default)]
    pub endpoint_id: Option<String>,
    #[serde(default = "default_track_primary")]
    pub track: String,
}

fn default_root_path() -> String {
    "/".to_string()
}

fn default_track_primary() -> String {
    "primary".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct MeshConfig {
    pub node_id: String,
    pub sample_interval_secs: u64,
    pub probe_stale_after_secs: u64,
    pub tailscale_enabled: bool,
    pub system_units: Vec<String>,
    pub user_units: Vec<String>,
    pub mounts: Vec<String>,
    pub disk_warn_pct: u8,
    pub disk_critical_pct: u8,
    pub steal_warn_pct: f64,
    pub nodes: Vec<MeshNodeConfig>,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            node_id: "hub-local".to_string(),
            sample_interval_secs: 30,
            probe_stale_after_secs: 120,
            tailscale_enabled: true,
            system_units: Vec::new(),
            user_units: Vec::new(),
            mounts: vec!["/".to_string()],
            disk_warn_pct: 80,
            disk_critical_pct: 90,
            steal_warn_pct: 35.0,
            nodes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct MeshNodeConfig {
    pub id: String,
    pub display_name: String,
    #[serde(default = "default_node_role")]
    pub role: String,
    #[serde(default)]
    pub tailscale_ip: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub expected_services: Vec<String>,
}

fn default_node_role() -> String {
    "edge".to_string()
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct AiPipeConfig {
    pub upstreams: Vec<AiUpstreamConfig>,
    pub mcp_profiles: Vec<McpProfileConfig>,
    pub model_aliases: Vec<ModelAliasConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AiUpstreamConfig {
    pub id: String,
    #[serde(default = "default_mcp_upstream_kind")]
    pub kind: EndpointKind,
    pub url: String,
    #[serde(default)]
    pub auth_mode: UpstreamAuthMode,
    #[serde(default)]
    pub auth_header: Option<String>,
    #[serde(default)]
    pub auth_secret_ref: Option<SecretRef>,
    #[serde(default = "default_true")]
    pub disable_keepalive: bool,
    #[serde(default = "default_upstream_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_mcp_upstream_kind() -> EndpointKind {
    EndpointKind::McpUpstream
}

fn default_true() -> bool {
    true
}

fn default_upstream_timeout_secs() -> u64 {
    60
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct McpProfileConfig {
    pub id: String,
    pub path: String,
    pub upstream_id: String,
    #[serde(default = "default_mcp_auth_scheme")]
    pub auth_scheme: AuthSchemeRequirement,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub allow_tools: Vec<String>,
    #[serde(default)]
    pub deny_tools: Vec<String>,
    #[serde(default = "default_write_tool_prefixes")]
    pub write_tool_prefixes: Vec<String>,
    #[serde(default = "default_strip_headers")]
    pub strip_headers: Vec<String>,
    #[serde(default)]
    pub inject_headers: BTreeMap<String, String>,
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: Option<usize>,
    #[serde(default)]
    pub rate_limit_rpm: Option<u32>,
    #[serde(default)]
    pub resource_name: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

fn default_mcp_auth_scheme() -> AuthSchemeRequirement {
    AuthSchemeRequirement::AmpJwt
}

fn default_write_tool_prefixes() -> Vec<String> {
    [
        "write_", "delete_", "remove_", "update_", "create_", "set_", "put_", "patch_", "apply_",
        "drop_", "add_", "save_", "store_", "insert_", "edit_",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_strip_headers() -> Vec<String> {
    vec!["x-nmem-space-protocol".to_string()]
}

fn default_max_response_bytes() -> Option<usize> {
    Some(262_144)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ModelAliasConfig {
    pub alias: String,
    pub upstream_id: String,
    pub upstream_model: String,
    pub context_window: u32,
    #[serde(default)]
    pub max_output_tokens: Option<u32>,
    #[serde(default)]
    pub allowed_efforts: Vec<String>,
    #[serde(default)]
    pub denied_efforts: Vec<String>,
    #[serde(default)]
    pub rpm_limit: Option<u32>,
    #[serde(default)]
    pub daily_budget_usd: Option<f64>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub phase_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct PortalConfig {
    pub title: String,
    pub groups: Vec<PortalGroupConfig>,
}

impl Default for PortalConfig {
    fn default() -> Self {
        Self {
            title: "Cardo Hub".to_string(),
            groups: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PortalGroupConfig {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub services: Vec<PortalServiceConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PortalServiceConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub local_url: Option<String>,
    #[serde(default)]
    pub tailnet_url: Option<String>,
    #[serde(default)]
    pub public_url: Option<String>,
    #[serde(default)]
    pub health_url: Option<String>,
    #[serde(default)]
    pub endpoint_id: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct LedgerConfig {
    pub sqlite_path: Option<PathBuf>,
    pub retention_days: u32,
    pub max_query_limit: usize,
    pub allowed_systemd_units: Vec<String>,
    pub tail_files: Vec<LogFileSource>,
    pub accept_probe_logs: bool,
}

impl Default for LedgerConfig {
    fn default() -> Self {
        Self {
            sqlite_path: None,
            retention_days: 7,
            max_query_limit: 500,
            allowed_systemd_units: Vec::new(),
            tail_files: Vec::new(),
            accept_probe_logs: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LogFileSource {
    pub id: String,
    pub service: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct ControlMcpConfig {
    pub enabled: bool,
    pub path: String,
    pub auth_scheme: AuthSchemeRequirement,
    pub plan_ttl_secs: u64,
    pub allow_apply: bool,
    pub max_backups: usize,
}

impl Default for ControlMcpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: "/cardo/mcp".to_string(),
            auth_scheme: AuthSchemeRequirement::AdminBearer,
            plan_ttl_secs: 600,
            allow_apply: true,
            max_backups: 20,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct UpdateConfig {
    pub enabled: bool,
    pub repo: String,
    pub api_base: String,
    pub publisher_pubkey_hex: Option<String>,
    pub proxy_url: Option<String>,
    pub idle_window_start: String,
    pub idle_window_end: String,
    pub min_idle_secs: u64,
    pub github_token_ref: Option<SecretRef>,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            repo: "example-org/cardo".to_string(),
            api_base: "https://api.github.com".to_string(),
            publisher_pubkey_hex: None,
            proxy_url: None,
            idle_window_start: "03:00".to_string(),
            idle_window_end: "05:00".to_string(),
            min_idle_secs: 120,
            github_token_ref: None,
        }
    }
}

impl CardoConfig {
    /// Projects declarative configuration into Primitive 1 (`Endpoint`) coordinates.
    pub fn to_endpoints(&self) -> Vec<Endpoint> {
        let mut out = Vec::new();
        for route in &self.ingress.routes {
            out.push(Endpoint {
                id: format!("ingress:{}", route.id),
                kind: EndpointKind::CloudflareIngress,
                plane: Plane::Yang,
                address: format!("https://{}{}", route.host, route.path_prefix),
                transport: TransportKind::Https,
                tls: true,
                auth_ref: Some(route.auth_mode.as_str().to_string()),
                health: HealthStatus::Unknown,
                labels: BTreeMap::from([
                    ("track".to_string(), route.track.clone()),
                    ("target".to_string(), route.target_url.clone()),
                ]),
            });
        }
        for up in &self.ai_pipe.upstreams {
            let tls = up.url.starts_with("https://");
            out.push(Endpoint {
                id: up.id.clone(),
                kind: up.kind,
                plane: Plane::Yang,
                address: up.url.clone(),
                transport: if up.kind == EndpointKind::McpUpstream {
                    TransportKind::StreamableHttp
                } else if tls {
                    TransportKind::Https
                } else {
                    TransportKind::Http
                },
                tls,
                auth_ref: up.auth_secret_ref.as_ref().map(|s| s.as_str().to_string()),
                health: HealthStatus::Unknown,
                labels: BTreeMap::from([(
                    "auth_mode".to_string(),
                    up.auth_mode.as_str().to_string(),
                )]),
            });
        }
        for node in &self.mesh.nodes {
            let addr = node
                .tailscale_ip
                .clone()
                .or_else(|| node.address.clone())
                .unwrap_or_default();
            out.push(Endpoint {
                id: format!("node:{}", node.id),
                kind: EndpointKind::RemoteNode,
                plane: Plane::Yin,
                address: addr,
                transport: TransportKind::Https,
                tls: true,
                auth_ref: self
                    .identity
                    .probe_hmac_secret
                    .as_ref()
                    .map(|s| s.as_str().to_string()),
                health: HealthStatus::Unknown,
                labels: BTreeMap::from([("role".to_string(), node.role.clone())]),
            });
        }
        out
    }

    /// Projects declarative AI Pipe profiles & model aliases into Primitive 2 (`Policy`) contracts.
    pub fn to_policies(&self) -> Vec<Policy> {
        let model_map: BTreeMap<String, String> = self
            .ai_pipe
            .model_aliases
            .iter()
            .map(|m| {
                (
                    m.alias.clone(),
                    format!("{}:{}", m.upstream_id, m.upstream_model),
                )
            })
            .collect();

        let mut policies: Vec<Policy> = self
            .ai_pipe
            .mcp_profiles
            .iter()
            .map(|p| Policy {
                id: p.id.clone(),
                scope: p.path.clone(),
                allow_tools: p.allow_tools.clone(),
                deny_tools: p.deny_tools.clone(),
                strip_headers: p.strip_headers.clone(),
                inject_headers: p.inject_headers.clone(),
                max_response_bytes: p.max_response_bytes,
                rate_limit_rpm: p.rate_limit_rpm,
                model_aliases: BTreeMap::new(),
                redact_rules: self.vault.extra_redact_patterns.clone(),
                read_only: p.read_only,
            })
            .collect();

        if !model_map.is_empty() {
            policies.push(Policy {
                id: "model_contracts".to_string(),
                scope: "/v1/*".to_string(),
                allow_tools: Vec::new(),
                deny_tools: Vec::new(),
                strip_headers: Vec::new(),
                inject_headers: BTreeMap::new(),
                max_response_bytes: None,
                rate_limit_rpm: None,
                model_aliases: model_map,
                redact_rules: self.vault.extra_redact_patterns.clone(),
                read_only: false,
            });
        }

        policies
    }
}
