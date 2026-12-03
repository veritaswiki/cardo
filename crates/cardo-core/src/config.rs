//! Declarative YAML configuration for Cardo, zero-plaintext secret guard,
//! bind/conflict validation, and structured configuration diffing.

use crate::crypto::{
    ensure_dir_0700, sha256_hex, verify_ed25519_pubkey_hex, verify_mode_0600, write_file_0600,
};
use crate::model::{
    Endpoint, EndpointKind, ExposureKind, HealthStatus, Plane, Policy, TransportKind,
};
use crate::redact::{compile_extra_patterns, redact_json_value};
use crate::telemetry::is_valid_unit_name;
use crate::update::parse_hhmm;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use url::Url;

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
/// custom header name.
pub fn build_upstream_auth_header(
    auth_mode: UpstreamAuthMode,
    auth_header: Option<&str>,
    secret: Option<&str>,
) -> Option<(String, String)> {
    let secret = secret.map(str::trim).filter(|s| !s.is_empty())?;
    match auth_mode {
        UpstreamAuthMode::BearerInject => {
            let header_name = auth_header
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Authorization")
                .to_string();
            Some((header_name, format!("Bearer {secret}")))
        }
        UpstreamAuthMode::HeaderInject => {
            let header_name = auth_header
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("X-Api-Key")
                .to_string();
            Some((header_name, secret.to_string()))
        }
        UpstreamAuthMode::None | UpstreamAuthMode::Passthrough => None,
    }
}

// ---------------------------------------------------------------------------
// SecretRef: Zero-Plaintext Guard
// ---------------------------------------------------------------------------

/// A reference to a credential stored outside configuration files.
///
/// MUST start with `env:<VAR_NAME>` or `file:<PATH>` (optionally suffixed with
/// `#json:<key>` or `#env:<KEY>` for structured credential files). Raw secrets
/// are rejected at validation time.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretRef(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretFileExtractor<'a> {
    RawTrimmed,
    JsonKey(&'a str),
    EnvKey(&'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretRefKind<'a> {
    Env(&'a str),
    File {
        path: &'a str,
        extractor: SecretFileExtractor<'a>,
    },
}

impl SecretRef {
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn parse_kind(&self) -> Result<SecretRefKind<'_>> {
        let raw = self.0.trim();
        if let Some(var) = raw.strip_prefix("env:") {
            let valid = !var.is_empty()
                && var
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if !valid {
                bail!("invalid env secret reference (expected 'env:VAR_NAME')");
            }
            return Ok(SecretRefKind::Env(var));
        }

        if let Some(rest) = raw.strip_prefix("file:") {
            if rest.is_empty() || rest.contains('\0') || rest.trim().is_empty() {
                bail!("invalid file secret reference (expected 'file:/path/to/secret')");
            }
            let (path, extractor) = match rest.split_once('#') {
                None => (rest, SecretFileExtractor::RawTrimmed),
                Some((p, frag)) => {
                    if let Some(key) = frag.strip_prefix("json:") {
                        if key.is_empty() {
                            bail!("empty #json: selector in file secret reference");
                        }
                        (p, SecretFileExtractor::JsonKey(key))
                    } else if let Some(key) = frag.strip_prefix("env:") {
                        if key.is_empty() {
                            bail!("empty #env: selector in file secret reference");
                        }
                        (p, SecretFileExtractor::EnvKey(key))
                    } else {
                        bail!(
                            "unsupported file secret selector '#{frag}' (use #json:<key> or #env:<KEY>)"
                        );
                    }
                }
            };
            if path.trim().is_empty() {
                bail!("empty path in file secret reference");
            }
            return Ok(SecretRefKind::File { path, extractor });
        }

        bail!(
            "secret reference must start with 'env:' or 'file:' (plaintext secrets are forbidden in config)"
        )
    }

    pub fn validate(&self, field_path: &str) -> Result<()> {
        self.parse_kind()
            .with_context(|| format!("invalid secret reference at '{field_path}'"))?;
        Ok(())
    }

    /// Resolves this `env:` or `file:` reference without ever leaking raw file paths,
    /// file contents, or secret values in error messages.
    pub fn resolve(&self, enforce_0600: bool) -> Result<String> {
        match self.parse_kind()? {
            SecretRefKind::Env(var) => {
                let val = std::env::var(var)
                    .map_err(|_| anyhow::anyhow!("environment secret reference is unset"))?;
                let trimmed = val.trim().to_string();
                if trimmed.is_empty() {
                    bail!("environment secret reference is empty");
                }
                Ok(trimmed)
            }
            SecretRefKind::File { path, extractor } => {
                let file_path = Path::new(path);
                let _meta = std::fs::metadata(file_path)
                    .map_err(|_| anyhow::anyhow!("secret file reference is unavailable"))?;
                if enforce_0600 && verify_mode_0600(file_path).is_err() {
                    bail!("secret file reference failed strict 0600 permission policy");
                }
                let content = std::fs::read_to_string(file_path)
                    .map_err(|_| anyhow::anyhow!("failed reading secret file reference"))?;
                let extracted = extract_secret_from_content(&content, extractor)?;
                if extracted.is_empty() {
                    bail!("resolved secret value is empty");
                }
                Ok(extracted)
            }
        }
    }
}

fn extract_secret_from_content(
    content: &str,
    extractor: SecretFileExtractor<'_>,
) -> Result<String> {
    match extractor {
        SecretFileExtractor::RawTrimmed => Ok(content.trim().to_string()),
        SecretFileExtractor::JsonKey(key) => {
            let parsed: serde_json::Value = serde_json::from_str(content)
                .map_err(|_| anyhow::anyhow!("secret file is not valid JSON"))?;
            let target = parsed.get(key).or_else(|| {
                let mut cur = &parsed;
                for segment in key.split('.') {
                    cur = cur.get(segment)?;
                }
                Some(cur)
            });
            let val = target
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("requested JSON secret key is missing or empty"))?;
            Ok(val.to_string())
        }
        SecretFileExtractor::EnvKey(key) => {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let stripped = trimmed
                    .strip_prefix("export ")
                    .map(str::trim_start)
                    .unwrap_or(trimmed);
                let Some((k, raw_val)) = stripped.split_once('=') else {
                    continue;
                };
                if k.trim() != key {
                    continue;
                }
                let v = strip_matching_quotes(raw_val.trim()).trim();
                if !v.is_empty() {
                    return Ok(v.to_string());
                }
            }
            bail!("requested env key in secret file is missing or empty")
        }
    }
}

fn strip_matching_quotes(val: &str) -> &str {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        &val[1..val.len() - 1]
    } else {
        val
    }
}

// ---------------------------------------------------------------------------
// Declarative Configuration Sections
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct CardoConfig {
    pub version: u32,
    pub server: ServerConfig,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct ServerConfig {
    pub bind_host: String,
    pub port: u16,
    pub data_dir: PathBuf,
    pub max_request_body_bytes: usize,
    pub drain_timeout_secs: u64,
    pub pulse_channel_capacity: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_host: "127.0.0.1".to_string(),
            port: 18080,
            data_dir: PathBuf::from("./data"),
            max_request_body_bytes: 4 * 1024 * 1024,
            drain_timeout_secs: 15,
            pulse_channel_capacity: 1024,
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

// ---------------------------------------------------------------------------
// Validation & Conflict Detection
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ValidationReport {
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

fn is_tailnet_or_private_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat_tailnet = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    ip.is_loopback() || ip.is_private() || ip.is_link_local() || is_cgnat_tailnet
}

fn is_tailnet_or_private_v6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    ip.is_loopback() || is_ula || is_link_local
}

/// Validates that `server.bind_host` is strictly loopback (`127.0.0.1` / `::1` /
/// `localhost`) or an explicit private/Tailnet address, and NEVER a wildcard
/// (`0.0.0.0` / `::`) or public routable interface.
pub fn validate_bind_host(host: &str) -> Result<()> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        bail!("server.bind_host must not be empty");
    }
    if trimmed == "*" || trimmed == "0.0.0.0" || trimmed == "::" || trimmed == "[::]" {
        bail!(
            "wildcard bind_host '{trimmed}' is forbidden; bind to 127.0.0.1, ::1, or an explicit Tailnet/private IP"
        );
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }
    let clean = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let ip: IpAddr = clean.parse().with_context(|| {
        format!("server.bind_host '{trimmed}' must be 'localhost' or a valid IP address")
    })?;
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() {
                bail!("server.bind_host '{trimmed}' is not a valid unicast bind address");
            }
            if !is_tailnet_or_private_v4(v4) {
                bail!(
                    "server.bind_host '{trimmed}' must be loopback, private RFC1918, or Tailnet 100.64.0.0/10"
                );
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() {
                bail!("server.bind_host '{trimmed}' is not a valid unicast bind address");
            }
            if !is_tailnet_or_private_v6(v6) {
                bail!("server.bind_host '{trimmed}' must be loopback (::1) or ULA/Tailnet IPv6");
            }
        }
    }
    Ok(())
}

pub fn normalize_route_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() > 1 {
        trimmed.trim_end_matches('/').to_string()
    } else {
        trimmed.to_string()
    }
}

/// Segment-boundary prefix matcher shared by Ingress, Identity ACL, AiPipe, and Kernel.
pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let norm_path = normalize_route_path(path);
    let norm_prefix = normalize_route_path(prefix);
    if norm_prefix.is_empty() {
        return false;
    }
    if norm_prefix == "/" {
        return norm_path.starts_with('/');
    }
    norm_path == norm_prefix
        || (norm_path.starts_with(&norm_prefix)
            && norm_path.as_bytes().get(norm_prefix.len()) == Some(&b'/'))
}

/// Resolves a configured path relative to `data_dir`, mapping `./data/...` and `data/...`
/// into `data_dir` while preserving absolute paths unchanged.
pub fn resolve_data_path(data_dir: &Path, configured: &str) -> PathBuf {
    let raw = Path::new(configured.trim());
    if raw.is_absolute() {
        return raw.to_path_buf();
    }
    if let Ok(stripped) = raw.strip_prefix("./data") {
        return if stripped.as_os_str().is_empty() {
            data_dir.to_path_buf()
        } else {
            data_dir.join(stripped)
        };
    }
    if let Ok(stripped) = raw.strip_prefix("data") {
        return if stripped.as_os_str().is_empty() {
            data_dir.to_path_buf()
        } else {
            data_dir.join(stripped)
        };
    }
    data_dir.join(raw.strip_prefix("./").unwrap_or(raw))
}

fn validate_url_field(raw: &str, field: &str, allowed_schemes: &[&str]) -> Result<()> {
    let parsed = Url::parse(raw.trim()).with_context(|| format!("invalid URL at '{field}'"))?;
    if !allowed_schemes.contains(&parsed.scheme()) {
        bail!(
            "unsupported URL scheme '{}' at '{field}' (allowed: {})",
            parsed.scheme(),
            allowed_schemes.join(", ")
        );
    }
    Ok(())
}

impl CardoConfig {
    pub fn load_from_yaml_str(raw: &str) -> Result<Self> {
        let cfg: Self = serde_yaml::from_str(raw).context("failed to parse Cardo YAML config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed reading config file {}", path.display()))?;
        Self::load_from_yaml_str(&raw)
            .with_context(|| format!("invalid config in {}", path.display()))
    }

    pub fn to_yaml_string(&self) -> Result<String> {
        serde_yaml::to_string(self).context("failed serializing CardoConfig to YAML")
    }

    pub fn canonical_sha256(&self) -> Result<String> {
        let val = serde_json::to_value(self).context("failed serializing config to JSON")?;
        let bytes = serde_json::to_vec(&val).context("failed encoding canonical JSON")?;
        Ok(sha256_hex(&bytes))
    }

    pub fn validate(&self) -> Result<()> {
        let report = self.validate_report();
        if report.valid {
            Ok(())
        } else {
            bail!(
                "configuration validation failed ({} error(s)):\n- {}",
                report.errors.len(),
                report.errors.join("\n- ")
            )
        }
    }

    pub fn validate_report(&self) -> ValidationReport {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();

        if self.version != 1 {
            errors.push(format!(
                "unsupported config version {} (expected 1)",
                self.version
            ));
        }

        // 1. Server guards
        if let Err(e) = validate_bind_host(&self.server.bind_host) {
            errors.push(e.to_string());
        }
        if self.server.port == 0 {
            errors.push("server.port must be > 0".to_string());
        }
        if self.server.pulse_channel_capacity == 0 {
            errors.push("server.pulse_channel_capacity must be > 0".to_string());
        }

        // 2. Identity & SecretRef guards
        if let Some(ref s) = self.identity.admin_session_secret
            && let Err(e) = s.validate("identity.admin_session_secret")
        {
            errors.push(e.to_string());
        }
        if let Some(ref s) = self.identity.admin_bearer_token
            && let Err(e) = s.validate("identity.admin_bearer_token")
        {
            errors.push(e.to_string());
        }
        if let Some(ref s) = self.identity.probe_hmac_secret
            && let Err(e) = s.validate("identity.probe_hmac_secret")
        {
            errors.push(e.to_string());
        }
        if self.identity.probe_replay_window_secs == 0 {
            errors.push("identity.probe_replay_window_secs must be > 0".to_string());
        }
        if let Some(ref amp) = self.identity.amp_jwt
            && amp.enabled
        {
            if let Err(e) = validate_url_field(
                &amp.jwks_url,
                "identity.amp_jwt.jwks_url",
                &["https", "http"],
            ) {
                errors.push(e.to_string());
            }
            if amp.issuer.trim().is_empty() {
                errors.push("identity.amp_jwt.issuer must not be empty when enabled".to_string());
            }
            if amp.audience.trim().is_empty() {
                errors.push("identity.amp_jwt.audience must not be empty when enabled".to_string());
            }
            if let Some(ref p) = amp.proxy_url
                && let Err(e) = validate_url_field(
                    p,
                    "identity.amp_jwt.proxy_url",
                    &["http", "https", "socks5", "socks5h"],
                )
            {
                errors.push(e.to_string());
            }
        }
        if let Some(ref oauth) = self.identity.oauth21 {
            if let Err(e) = oauth
                .passphrase_ref
                .validate("identity.oauth21.passphrase_ref")
            {
                errors.push(e.to_string());
            }
            if let Err(e) = oauth
                .jwt_secret_ref
                .validate("identity.oauth21.jwt_secret_ref")
            {
                errors.push(e.to_string());
            }
            if let Err(e) = oauth
                .csrf_secret_ref
                .validate("identity.oauth21.csrf_secret_ref")
            {
                errors.push(e.to_string());
            }
            if let Some(ref s) = oauth.static_client_secret_ref
                && let Err(e) = s.validate("identity.oauth21.static_client_secret_ref")
            {
                errors.push(e.to_string());
            }
            if oauth.enabled
                && let Err(e) = validate_url_field(
                    &oauth.public_base_url,
                    "identity.oauth21.public_base_url",
                    &["https", "http"],
                )
            {
                errors.push(e.to_string());
            }
        }
        let mut bearer_ids = BTreeSet::new();
        for (idx, client) in self.identity.static_bearers.iter().enumerate() {
            let id = client.id.trim();
            if id.is_empty() {
                errors.push(format!(
                    "identity.static_bearers[{idx}].id must not be empty"
                ));
            } else if !bearer_ids.insert(id.to_string()) {
                errors.push(format!("duplicate static bearer client id '{id}'"));
            }
            if let Err(e) = client
                .token_ref
                .validate(&format!("identity.static_bearers[{idx}].token_ref"))
            {
                errors.push(e.to_string());
            }
        }

        // 3. Vault guards
        if let Err(e) = compile_extra_patterns(&self.vault.extra_redact_patterns) {
            errors.push(format!("invalid vault.extra_redact_patterns: {e}"));
        }
        for (name, sref) in &self.vault.named_secrets {
            if let Err(e) = sref.validate(&format!("vault.named_secrets.{name}")) {
                errors.push(e.to_string());
            }
        }

        // 4. Ingress guards & duplicate host+path detection
        if let Some(ref s) = self.ingress.cloudflare_account_id_ref
            && let Err(e) = s.validate("ingress.cloudflare_account_id_ref")
        {
            errors.push(e.to_string());
        }
        if let Some(ref s) = self.ingress.cloudflare_api_token_ref
            && let Err(e) = s.validate("ingress.cloudflare_api_token_ref")
        {
            errors.push(e.to_string());
        }
        let mut ingress_ids = BTreeSet::new();
        let mut ingress_host_paths = BTreeSet::new();
        for (idx, route) in self.ingress.routes.iter().enumerate() {
            let id = route.id.trim();
            if id.is_empty() {
                errors.push(format!("ingress.routes[{idx}].id must not be empty"));
            } else if !ingress_ids.insert(id.to_string()) {
                errors.push(format!("duplicate ingress route id '{id}'"));
            }
            if route.host.trim().is_empty() {
                errors.push(format!("ingress.routes[{idx}].host must not be empty"));
            }
            if !route.path_prefix.starts_with('/') {
                errors.push(format!(
                    "ingress.routes[{idx}].path_prefix '{}' must start with '/'",
                    route.path_prefix
                ));
            }
            let key = (
                route.host.trim().to_ascii_lowercase(),
                normalize_route_path(&route.path_prefix),
            );
            if !ingress_host_paths.insert(key.clone()) {
                errors.push(format!(
                    "duplicate ingress route for host '{}' and path '{}'",
                    key.0, key.1
                ));
            }
            if let Err(e) = validate_url_field(
                &route.target_url,
                &format!("ingress.routes[{idx}].target_url"),
                &["http", "https"],
            ) {
                errors.push(e.to_string());
            }
        }

        // 5. Mesh guards
        if self.mesh.disk_critical_pct > 100
            || self.mesh.disk_warn_pct > self.mesh.disk_critical_pct
        {
            errors.push(format!(
                "invalid mesh disk thresholds: disk_warn_pct ({}) must be <= disk_critical_pct ({}) <= 100",
                self.mesh.disk_warn_pct, self.mesh.disk_critical_pct
            ));
        }
        for unit in self
            .mesh
            .system_units
            .iter()
            .chain(self.mesh.user_units.iter())
            .chain(self.ledger.allowed_systemd_units.iter())
        {
            if !is_valid_unit_name(unit) {
                errors.push(format!("invalid systemd unit name in config: '{unit}'"));
            }
        }
        let mut node_ids = BTreeSet::new();
        for (idx, node) in self.mesh.nodes.iter().enumerate() {
            let id = node.id.trim();
            if id.is_empty() {
                errors.push(format!("mesh.nodes[{idx}].id must not be empty"));
            } else if !node_ids.insert(id.to_string()) {
                errors.push(format!("duplicate mesh node id '{id}'"));
            }
        }

        // 6. AiPipe guards & cross-reference checks
        let mut upstream_ids = BTreeSet::new();
        for (idx, up) in self.ai_pipe.upstreams.iter().enumerate() {
            let id = up.id.trim();
            if id.is_empty() {
                errors.push(format!("ai_pipe.upstreams[{idx}].id must not be empty"));
            } else if !upstream_ids.insert(id.to_string()) {
                errors.push(format!("duplicate ai_pipe upstream id '{id}'"));
            }
            if let Err(e) = validate_url_field(
                &up.url,
                &format!("ai_pipe.upstreams[{idx}].url"),
                &["http", "https"],
            ) {
                errors.push(e.to_string());
            }
            if let Some(ref s) = up.auth_secret_ref
                && let Err(e) = s.validate(&format!("ai_pipe.upstreams[{idx}].auth_secret_ref"))
            {
                errors.push(e.to_string());
            }
        }

        let control_path_norm = normalize_route_path(&self.control_mcp.path);
        if self.control_mcp.enabled && !self.control_mcp.path.starts_with('/') {
            errors.push(format!(
                "control_mcp.path '{}' must start with '/'",
                self.control_mcp.path
            ));
        }

        let mut profile_ids = BTreeSet::new();
        let mut profile_paths = BTreeSet::new();
        for (idx, prof) in self.ai_pipe.mcp_profiles.iter().enumerate() {
            let id = prof.id.trim();
            if id.is_empty() {
                errors.push(format!("ai_pipe.mcp_profiles[{idx}].id must not be empty"));
            } else if !profile_ids.insert(id.to_string()) {
                errors.push(format!("duplicate ai_pipe.mcp_profiles id '{id}'"));
            }
            if !prof.path.starts_with('/') {
                errors.push(format!(
                    "ai_pipe.mcp_profiles[{idx}].path '{}' must start with '/'",
                    prof.path
                ));
            }
            let norm = normalize_route_path(&prof.path);
            if !profile_paths.insert(norm.clone()) {
                errors.push(format!("duplicate ai_pipe.mcp_profiles path '{norm}'"));
            }
            if self.control_mcp.enabled && norm == control_path_norm {
                errors.push(format!(
                    "ai_pipe.mcp_profiles[{idx}].path '{norm}' collides with control_mcp.path"
                ));
            }
            if !upstream_ids.contains(prof.upstream_id.trim()) {
                errors.push(format!(
                    "ai_pipe.mcp_profiles[{idx}] ('{id}') references unknown upstream_id '{}'",
                    prof.upstream_id
                ));
            }
        }

        let mut model_aliases = BTreeSet::new();
        for (idx, alias) in self.ai_pipe.model_aliases.iter().enumerate() {
            let name = alias.alias.trim();
            if name.is_empty() {
                errors.push(format!(
                    "ai_pipe.model_aliases[{idx}].alias must not be empty"
                ));
            } else if !model_aliases.insert(name.to_string()) {
                errors.push(format!("duplicate ai_pipe.model_aliases alias '{name}'"));
            }
            if !upstream_ids.contains(alias.upstream_id.trim()) {
                errors.push(format!(
                    "ai_pipe.model_aliases[{idx}] ('{name}') references unknown upstream_id '{}'",
                    alias.upstream_id
                ));
            }
            if alias.context_window == 0 {
                errors.push(format!(
                    "ai_pipe.model_aliases[{idx}] ('{name}') context_window must be > 0"
                ));
            }
        }

        // 7. Portal duplicate group & service IDs
        let mut group_ids = BTreeSet::new();
        let mut service_ids = BTreeSet::new();
        for (gidx, group) in self.portal.groups.iter().enumerate() {
            let gid = group.id.trim();
            if gid.is_empty() {
                errors.push(format!("portal.groups[{gidx}].id must not be empty"));
            } else if !group_ids.insert(gid.to_string()) {
                errors.push(format!("duplicate portal group id '{gid}'"));
            }
            for (sidx, svc) in group.services.iter().enumerate() {
                let sid = svc.id.trim();
                if sid.is_empty() {
                    errors.push(format!(
                        "portal.groups[{gidx}].services[{sidx}].id must not be empty"
                    ));
                } else if !service_ids.insert(sid.to_string()) {
                    errors.push(format!("duplicate portal service id '{sid}'"));
                }
                if svc.local_url.is_none() && svc.tailnet_url.is_none() && svc.public_url.is_none()
                {
                    warnings.push(format!(
                        "portal service '{sid}' has no local_url, tailnet_url, or public_url"
                    ));
                }
            }
        }

        // 8. Ledger duplicate tail file IDs
        let mut tail_ids = BTreeSet::new();
        for (idx, src) in self.ledger.tail_files.iter().enumerate() {
            let id = src.id.trim();
            if id.is_empty() {
                errors.push(format!("ledger.tail_files[{idx}].id must not be empty"));
            } else if !tail_ids.insert(id.to_string()) {
                errors.push(format!("duplicate ledger.tail_files id '{id}'"));
            }
        }

        // 9. Update guards (HH:MM idle window, pubkey, proxy URL, github token ref)
        if let Err(e) = parse_hhmm(&self.update.idle_window_start) {
            errors.push(format!("invalid update.idle_window_start: {e}"));
        }
        if let Err(e) = parse_hhmm(&self.update.idle_window_end) {
            errors.push(format!("invalid update.idle_window_end: {e}"));
        }
        if let Some(ref pk) = self.update.publisher_pubkey_hex
            && let Err(e) = verify_ed25519_pubkey_hex(pk)
        {
            errors.push(format!("invalid update.publisher_pubkey_hex: {e}"));
        }
        if let Some(ref proxy) = self.update.proxy_url
            && let Err(e) = validate_url_field(
                proxy,
                "update.proxy_url",
                &["http", "https", "socks5", "socks5h"],
            )
        {
            errors.push(e.to_string());
        }
        if let Some(ref tok) = self.update.github_token_ref
            && let Err(e) = tok.validate("update.github_token_ref")
        {
            errors.push(e.to_string());
        }

        // Non-fatal advisories
        if self.control_mcp.enabled
            && self.identity.admin_bearer_token.is_none()
            && self.identity.admin_session_secret.is_none()
        {
            warnings.push(
                "control_mcp is enabled without admin_bearer_token or admin_session_secret"
                    .to_string(),
            );
        }
        if self.update.enabled && self.update.publisher_pubkey_hex.is_none() {
            warnings.push(
                "update.enabled is true without update.publisher_pubkey_hex; signed updates cannot be applied until a publisher key is configured"
                    .to_string(),
            );
        }

        ValidationReport {
            valid: errors.is_empty(),
            errors,
            warnings,
        }
    }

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

// ---------------------------------------------------------------------------
// Structured Configuration Diff Engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigDiffEntry {
    pub path: String,
    pub value: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigDiffChange {
    pub path: String,
    pub before: serde_json::Value,
    pub after: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigDiff {
    pub added: Vec<ConfigDiffEntry>,
    pub removed: Vec<ConfigDiffEntry>,
    pub changed: Vec<ConfigDiffChange>,
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub old_sha256: String,
    pub new_sha256: String,
}

fn json_item_key(val: &serde_json::Value) -> Option<String> {
    let obj = val.as_object()?;
    for field in ["id", "alias", "path"] {
        if let Some(s) = obj.get(field).and_then(serde_json::Value::as_str)
            && !s.is_empty()
        {
            return Some(format!("{field}={s}"));
        }
    }
    None
}

fn diff_json(
    prefix: &str,
    old: &serde_json::Value,
    new: &serde_json::Value,
    added: &mut Vec<ConfigDiffEntry>,
    removed: &mut Vec<ConfigDiffEntry>,
    changed: &mut Vec<ConfigDiffChange>,
) {
    if old == new {
        return;
    }

    match (old, new) {
        (serde_json::Value::Object(o_map), serde_json::Value::Object(n_map)) => {
            let mut keys: BTreeSet<&String> = BTreeSet::new();
            keys.extend(o_map.keys());
            keys.extend(n_map.keys());

            for k in keys {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                match (o_map.get(k), n_map.get(k)) {
                    (None, Some(nv)) => added.push(ConfigDiffEntry {
                        path,
                        value: nv.clone(),
                    }),
                    (Some(ov), None) => removed.push(ConfigDiffEntry {
                        path,
                        value: ov.clone(),
                    }),
                    (Some(ov), Some(nv)) => diff_json(&path, ov, nv, added, removed, changed),
                    (None, None) => {}
                }
            }
        }
        (serde_json::Value::Array(o_arr), serde_json::Value::Array(n_arr)) => {
            let all_keyed = (!o_arr.is_empty() || !n_arr.is_empty())
                && o_arr.iter().all(|v| json_item_key(v).is_some())
                && n_arr.iter().all(|v| json_item_key(v).is_some());

            if all_keyed {
                let mut o_by_key = BTreeMap::new();
                for v in o_arr {
                    if let Some(k) = json_item_key(v) {
                        o_by_key.insert(k, v);
                    }
                }
                let mut n_by_key = BTreeMap::new();
                for v in n_arr {
                    if let Some(k) = json_item_key(v) {
                        n_by_key.insert(k, v);
                    }
                }
                let mut keys: BTreeSet<&String> = BTreeSet::new();
                keys.extend(o_by_key.keys());
                keys.extend(n_by_key.keys());

                for k in keys {
                    let path = format!("{prefix}[{k}]");
                    match (o_by_key.get(k), n_by_key.get(k)) {
                        (None, Some(nv)) => added.push(ConfigDiffEntry {
                            path,
                            value: (*nv).clone(),
                        }),
                        (Some(ov), None) => removed.push(ConfigDiffEntry {
                            path,
                            value: (*ov).clone(),
                        }),
                        (Some(ov), Some(nv)) => diff_json(&path, ov, nv, added, removed, changed),
                        (None, None) => {}
                    }
                }
            } else {
                changed.push(ConfigDiffChange {
                    path: prefix.to_string(),
                    before: old.clone(),
                    after: new.clone(),
                });
            }
        }
        _ => {
            changed.push(ConfigDiffChange {
                path: prefix.to_string(),
                before: old.clone(),
                after: new.clone(),
            });
        }
    }
}

/// Computes a deterministic, redacted structural diff between two `CardoConfig`
/// snapshots together with validation results for `new`.
pub fn diff_configs(old: &CardoConfig, new: &CardoConfig) -> ConfigDiff {
    let mut old_val = serde_json::to_value(old).unwrap_or(serde_json::Value::Null);
    let mut new_val = serde_json::to_value(new).unwrap_or(serde_json::Value::Null);

    let old_sha256 = serde_json::to_vec(&old_val)
        .map(|b| sha256_hex(&b))
        .unwrap_or_default();
    let new_sha256 = serde_json::to_vec(&new_val)
        .map(|b| sha256_hex(&b))
        .unwrap_or_default();

    // Belt-and-suspenders redaction in case an unvalidated `new` contains raw tokens.
    redact_json_value(&mut old_val);
    redact_json_value(&mut new_val);

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    diff_json(
        "",
        &old_val,
        &new_val,
        &mut added,
        &mut removed,
        &mut changed,
    );

    let report = new.validate_report();
    ConfigDiff {
        added,
        removed,
        changed,
        valid: report.valid,
        errors: report.errors,
        warnings: report.warnings,
        old_sha256,
        new_sha256,
    }
}

// ---------------------------------------------------------------------------
// Canonical Single-Owner Config Backup Helpers (`data_dir/backups/snapshot-*.yaml`)
// ---------------------------------------------------------------------------

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Lists active (unconsumed) `data_dir/backups/snapshot-*.yaml` files sorted oldest-first.
pub fn list_config_backups(data_dir: &Path) -> Vec<PathBuf> {
    let backup_dir = data_dir.join("backups");
    let Ok(entries) = std::fs::read_dir(&backup_dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("snapshot-") && n.ends_with(".yaml"))
        })
        .collect();
    files.sort();
    files
}

/// Writes a single `0600` `snapshot-*.yaml` backup inside `0700` `data_dir/backups/`
/// and prunes older active `snapshot-*.yaml` files beyond `max_backups`.
pub fn write_config_backup(
    data_dir: &Path,
    cfg: &CardoConfig,
    sha: &str,
    max_backups: usize,
) -> Result<PathBuf> {
    let backup_dir = data_dir.join("backups");
    ensure_dir_0700(&backup_dir)?;
    let yaml = cfg.to_yaml_string()?;
    let ts_ms = chrono::Utc::now().timestamp_millis();
    let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let sha_short: String = sha.chars().take(12).collect();
    let file_name = format!("snapshot-{ts_ms:016}-{seq:06}-{sha_short}.yaml");
    let path = backup_dir.join(file_name);
    write_file_0600(&path, yaml.as_bytes())?;

    let keep = max_backups.max(1);
    let mut all = list_config_backups(data_dir);
    if all.len() > keep {
        let remove_count = all.len() - keep;
        for old in all.drain(0..remove_count) {
            let _ = std::fs::remove_file(old);
        }
    }
    Ok(path)
}

/// Marks a consumed `snapshot-*.yaml` backup as `.yaml.restored` so audit history
/// stays intact while preventing `A <-> B` rollback ping-pong.
pub fn consume_config_backup(path: &Path) -> Result<PathBuf> {
    let archived = path.with_extension("yaml.restored");
    std::fs::rename(path, &archived).with_context(|| {
        format!(
            "failed archiving restored backup {}",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("backup")
        )
    })?;
    Ok(archived)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_validates_cleanly() {
        let cfg = CardoConfig::default();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn secret_ref_rejects_plaintext_and_accepts_env_and_file() {
        assert!(
            SecretRef::new("env:CARDO_ADMIN_TOKEN")
                .validate("test")
                .is_ok()
        );
        assert!(
            SecretRef::new("file:/run/secrets/cardo.token")
                .validate("test")
                .is_ok()
        );
        assert!(
            SecretRef::new("file:/etc/cardo/ovcli.conf#json:api_key")
                .validate("test")
                .is_ok()
        );
        assert!(
            SecretRef::new("file:/etc/cardo/magpie.env#env:MCP_TOKEN")
                .validate("test")
                .is_ok()
        );
        assert!(
            SecretRef::new("raw_secret_value_123")
                .validate("test")
                .is_err()
        );
        assert!(SecretRef::new("env:bad-name").validate("test").is_err());
        assert!(SecretRef::new("file:").validate("test").is_err());
    }

    #[test]
    fn bind_host_guard_blocks_wildcards_and_public_ips() {
        assert!(validate_bind_host("127.0.0.1").is_ok());
        assert!(validate_bind_host("::1").is_ok());
        assert!(validate_bind_host("localhost").is_ok());
        assert!(validate_bind_host("100.64.0.10").is_ok());
        assert!(validate_bind_host("192.168.1.20").is_ok());
        assert!(validate_bind_host("fd7a:115c:a1e0::1").is_ok());

        assert!(validate_bind_host("0.0.0.0").is_err());
        assert!(validate_bind_host("::").is_err());
        assert!(validate_bind_host("[::]").is_err());
        assert!(validate_bind_host("*").is_err());
        assert!(validate_bind_host("8.8.8.8").is_err());
    }

    #[test]
    fn typed_auth_enums_preserve_aliases_and_reject_unknown_typos() {
        assert_eq!(
            serde_yaml::from_str::<AuthSchemeRequirement>("\"anonymous\"").unwrap(),
            AuthSchemeRequirement::None
        );
        assert_eq!(
            serde_yaml::from_str::<AuthSchemeRequirement>("\"bearer\"").unwrap(),
            AuthSchemeRequirement::StaticBearer
        );
        assert_eq!(
            serde_yaml::from_str::<AuthSchemeRequirement>("\"admin\"").unwrap(),
            AuthSchemeRequirement::AdminSession
        );
        assert_eq!(
            serde_yaml::from_str::<AuthSchemeRequirement>("\"admin_bearer\"").unwrap(),
            AuthSchemeRequirement::AdminBearer
        );
        assert_eq!(
            serde_yaml::from_str::<AuthSchemeRequirement>("\"oauth\"").unwrap(),
            AuthSchemeRequirement::OAuth21
        );
        assert_eq!(
            serde_yaml::from_str::<AuthSchemeRequirement>("\"oauth21\"").unwrap(),
            AuthSchemeRequirement::OAuth21
        );
        assert_eq!(
            serde_yaml::from_str::<AuthSchemeRequirement>("\"oauth21_or_bearer\"").unwrap(),
            AuthSchemeRequirement::OAuth21OrBearer
        );
        // Typo MUST fail parse cleanly instead of silently downgrading
        assert!(serde_yaml::from_str::<AuthSchemeRequirement>("\"amp_jtw\"").is_err());
        assert!(serde_yaml::from_str::<AuthSchemeRequirement>("\"oath21\"").is_err());

        // UpstreamAuthMode aliases & header builder consistency
        assert_eq!(
            serde_yaml::from_str::<UpstreamAuthMode>("\"strip\"").unwrap(),
            UpstreamAuthMode::None
        );
        assert_eq!(
            serde_yaml::from_str::<UpstreamAuthMode>("\"none\"").unwrap(),
            UpstreamAuthMode::None
        );
        assert!(serde_yaml::from_str::<UpstreamAuthMode>("\"unknown_mode\"").is_err());

        assert_eq!(
            build_upstream_auth_header(
                UpstreamAuthMode::BearerInject,
                Some("X-Custom-Auth"),
                Some("tok123")
            ),
            Some(("X-Custom-Auth".to_string(), "Bearer tok123".to_string()))
        );
        assert_eq!(
            build_upstream_auth_header(UpstreamAuthMode::HeaderInject, None, Some("api123")),
            Some(("X-Api-Key".to_string(), "api123".to_string()))
        );
        assert_eq!(
            build_upstream_auth_header(UpstreamAuthMode::None, None, Some("tok")),
            None
        );
    }

    #[test]
    fn canonical_secret_resolve_path_prefix_and_data_path_work() {
        let dir = tempfile::tempdir().unwrap();
        let raw_path = dir.path().join("raw.key");
        let json_path = dir.path().join("cfg.json");
        let env_path = dir.path().join("svc.env");

        crate::crypto::write_file_0600(&raw_path, b"  raw-val-01 \n").unwrap();
        crate::crypto::write_file_0600(&json_path, br#"{"nested":{"api_key":"json-val-02"}}"#)
            .unwrap();
        crate::crypto::write_file_0600(&env_path, b"# cmt\nexport TOK='env-val-03'\n").unwrap();

        assert_eq!(
            SecretRef::new(format!("file:{}", raw_path.display()))
                .resolve(true)
                .unwrap(),
            "raw-val-01"
        );
        assert_eq!(
            SecretRef::new(format!("file:{}#json:nested.api_key", json_path.display()))
                .resolve(true)
                .unwrap(),
            "json-val-02"
        );
        assert_eq!(
            SecretRef::new(format!("file:{}#env:TOK", env_path.display()))
                .resolve(true)
                .unwrap(),
            "env-val-03"
        );

        // Missing file error must NEVER leak raw file path
        let missing = dir.path().join("secret-missing-file.key");
        let err = SecretRef::new(format!("file:{}", missing.display()))
            .resolve(true)
            .unwrap_err();
        assert!(!err.to_string().contains("secret-missing-file.key"));

        // Path prefix matching & data path resolution
        assert!(path_matches_prefix("/mcp/nmem/ro", "/mcp/nmem/ro"));
        assert!(path_matches_prefix("/mcp/nmem/ro/sse", "/mcp/nmem/ro"));
        assert!(!path_matches_prefix("/mcp/nmem/ro2", "/mcp/nmem/ro"));
        assert!(path_matches_prefix("/anything", "/"));

        let data = Path::new("/var/lib/cardo");
        assert_eq!(
            resolve_data_path(data, "./data/oauth-state.json"),
            PathBuf::from("/var/lib/cardo/oauth-state.json")
        );
        assert_eq!(
            resolve_data_path(data, "data/audit.log"),
            PathBuf::from("/var/lib/cardo/audit.log")
        );
        assert_eq!(
            resolve_data_path(data, "/etc/cardo/custom.json"),
            PathBuf::from("/etc/cardo/custom.json")
        );
        assert_eq!(
            resolve_data_path(data, "oauth-state.json"),
            PathBuf::from("/var/lib/cardo/oauth-state.json")
        );
    }
}
