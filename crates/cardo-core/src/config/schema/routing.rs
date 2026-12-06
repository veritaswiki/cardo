//! Ingress, mesh, AI Pipe, portal, ledger, control MCP, and updater configuration schemas.

use super::super::secret_ref::SecretRef;
use super::{AuthSchemeRequirement, UpstreamAuthMode};
use crate::model::{EndpointKind, ExposureKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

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
    /// When true, unwraps single-frame `text/event-stream` `data: {...}` payloads into `application/json`.
    #[serde(default)]
    pub unwrap_sse_json: bool,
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
