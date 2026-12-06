//! Multi-tenant accounts, workspaces, RBAC roles, invites, API tokens,
//! auth session state, and per-workspace resource isolation DTOs.

use crate::config::{
    AiUpstreamConfig, ExternalOAuthKind, IngressRouteConfig, McpProfileConfig, MeshNodeConfig,
    ModelAliasConfig, PortalGroupConfig, RegistrationMode, normalize_route_path,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

// ---------------------------------------------------------------------------
// Multi-Tenant Accounts, Workspaces, RBAC, API Tokens & Resource Isolation DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceRole {
    Owner,
    Admin,
    Member,
    #[default]
    Viewer,
}

impl WorkspaceRole {
    /// Numeric privilege rank strictly ordered `Viewer(0) < Member(1) < Admin(2) < Owner(3)`.
    pub const fn rank(self) -> u8 {
        match self {
            Self::Viewer => 0,
            Self::Member => 1,
            Self::Admin => 2,
            Self::Owner => 3,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Member => "member",
            Self::Viewer => "viewer",
        }
    }

    /// True for `Owner` and `Admin`: may manage workspace members, invites, and settings.
    pub const fn can_manage_workspace(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }

    /// True for `Owner`, `Admin`, and `Member`: may mutate workspace-scoped resources.
    pub const fn can_edit_resources(self) -> bool {
        matches!(self, Self::Owner | Self::Admin | Self::Member)
    }

    /// True for `Owner`, `Admin`, and `Member`: may mint and revoke scoped API tokens.
    pub const fn can_manage_tokens(self) -> bool {
        matches!(self, Self::Owner | Self::Admin | Self::Member)
    }
}

impl Ord for WorkspaceRole {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for WorkspaceRole {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for WorkspaceRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WorkspaceRole {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "owner" => Ok(Self::Owner),
            "admin" => Ok(Self::Admin),
            "member" => Ok(Self::Member),
            "viewer" => Ok(Self::Viewer),
            other => anyhow::bail!("unknown workspace role '{other}'"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AccountUserView {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub display_name: String,
    pub avatar_url: Option<String>,
    pub is_superadmin: bool,
    #[serde(default)]
    pub providers: Vec<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct WorkspaceView {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub is_personal: bool,
    pub role: WorkspaceRole,
    pub member_count: usize,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct WorkspaceMemberView {
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    pub role: WorkspaceRole,
    pub joined_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct WorkspaceInviteView {
    pub id: String,
    pub workspace_id: String,
    pub role: WorkspaceRole,
    pub code_preview: String,
    pub expires_at: DateTime<Utc>,
    pub created_by: String,
    pub max_uses: u32,
    pub uses: u32,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct WorkspaceInviteCreated {
    pub invite: WorkspaceInviteView,
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ApiTokenView {
    pub id: String,
    pub workspace_id: String,
    pub name: String,
    pub prefix: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub allowed_routes: Vec<String>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ApiTokenCreated {
    pub token: ApiTokenView,
    pub secret: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct UserSessionView {
    pub id: String,
    pub active_workspace_id: String,
    pub user_agent: Option<String>,
    pub current: bool,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PublicOAuthProviderView {
    pub id: String,
    pub kind: ExternalOAuthKind,
    pub display_name: String,
    pub start_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AuthSessionState {
    pub authenticated: bool,
    pub auth_required: bool,
    pub setup_required: bool,
    pub registration_mode: RegistrationMode,
    pub legacy_admin_mode: bool,
    pub user: Option<AccountUserView>,
    pub active_workspace: Option<WorkspaceView>,
    #[serde(default)]
    pub workspaces: Vec<WorkspaceView>,
    #[serde(default)]
    pub oauth_providers: Vec<PublicOAuthProviderView>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct WorkspaceResourcesDoc {
    pub portal_groups: Vec<PortalGroupConfig>,
    pub ai_upstreams: Vec<AiUpstreamConfig>,
    pub mcp_profiles: Vec<McpProfileConfig>,
    pub model_contracts: Vec<ModelAliasConfig>,
    pub nodes: Vec<MeshNodeConfig>,
    pub ingress_routes: Vec<IngressRouteConfig>,
}

fn validate_safe_http_url(raw: &str, field: &str) -> Result<(), String> {
    let parsed =
        url::Url::parse(raw.trim()).map_err(|e| format!("invalid URL at '{field}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "unsupported URL scheme '{}' at '{field}' (allowed: http, https)",
            parsed.scheme()
        ));
    }
    if parsed.host_str().is_none() {
        return Err(format!("URL at '{field}' must specify a host"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "URL at '{field}' must not embed plaintext credentials"
        ));
    }
    Ok(())
}

/// Validates a per-workspace [`WorkspaceResourcesDoc`], enforcing zero plaintext secrets
/// (`env:` / `file:` refs only), unique IDs/paths/aliases, safe `http`/`https` URLs,
/// and valid MCP profile / model contract references to declared `ai_upstreams`.
pub fn validate_workspace_resources(doc: &WorkspaceResourcesDoc) -> Vec<String> {
    let mut errors = Vec::new();

    // 1. Portal groups & services
    let mut group_ids = BTreeSet::new();
    let mut service_ids = BTreeSet::new();
    for (gidx, group) in doc.portal_groups.iter().enumerate() {
        let gid = group.id.trim();
        if gid.is_empty() {
            errors.push(format!("portal_groups[{gidx}].id must not be empty"));
        } else if !group_ids.insert(gid.to_string()) {
            errors.push(format!("duplicate portal_groups id '{gid}'"));
        }
        for (sidx, svc) in group.services.iter().enumerate() {
            let sid = svc.id.trim();
            if sid.is_empty() {
                errors.push(format!(
                    "portal_groups[{gidx}].services[{sidx}].id must not be empty"
                ));
            } else if !service_ids.insert(sid.to_string()) {
                errors.push(format!("duplicate portal service id '{sid}'"));
            }
            if svc.name.trim().is_empty() {
                errors.push(format!(
                    "portal_groups[{gidx}].services[{sidx}].name must not be empty"
                ));
            }
            for (field, opt_url) in [
                ("local_url", svc.local_url.as_deref()),
                ("tailnet_url", svc.tailnet_url.as_deref()),
                ("public_url", svc.public_url.as_deref()),
                ("health_url", svc.health_url.as_deref()),
            ] {
                if let Some(u) = opt_url.map(str::trim).filter(|s| !s.is_empty())
                    && let Err(e) = validate_safe_http_url(
                        u,
                        &format!("portal_groups[{gidx}].services[{sidx}].{field}"),
                    )
                {
                    errors.push(e);
                }
            }
        }
    }

    // 2. AI upstreams (zero plaintext secrets + safe URLs + unique IDs)
    let mut upstream_ids = BTreeSet::new();
    for (idx, up) in doc.ai_upstreams.iter().enumerate() {
        let id = up.id.trim();
        if id.is_empty() {
            errors.push(format!("ai_upstreams[{idx}].id must not be empty"));
        } else if !upstream_ids.insert(id.to_string()) {
            errors.push(format!("duplicate ai_upstreams id '{id}'"));
        }
        if let Err(e) = validate_safe_http_url(&up.url, &format!("ai_upstreams[{idx}].url")) {
            errors.push(e);
        }
        if let Some(ref sref) = up.auth_secret_ref
            && let Err(e) = sref.validate(&format!("ai_upstreams[{idx}].auth_secret_ref"))
        {
            errors.push(e.to_string());
        }
    }

    // 3. MCP profiles (unique IDs & paths + valid upstream reference)
    let mut profile_ids = BTreeSet::new();
    let mut profile_paths = BTreeSet::new();
    for (idx, prof) in doc.mcp_profiles.iter().enumerate() {
        let id = prof.id.trim();
        if id.is_empty() {
            errors.push(format!("mcp_profiles[{idx}].id must not be empty"));
        } else if !profile_ids.insert(id.to_string()) {
            errors.push(format!("duplicate mcp_profiles id '{id}'"));
        }
        if !prof.path.starts_with('/') {
            errors.push(format!(
                "mcp_profiles[{idx}].path '{}' must start with '/'",
                prof.path
            ));
        }
        let norm = normalize_route_path(&prof.path);
        if !profile_paths.insert(norm.clone()) {
            errors.push(format!("duplicate mcp_profiles path '{norm}'"));
        }
        if !upstream_ids.contains(prof.upstream_id.trim()) {
            errors.push(format!(
                "mcp_profiles[{idx}] ('{id}') references unknown upstream_id '{}'",
                prof.upstream_id
            ));
        }
    }

    // 4. Model contracts (unique aliases + positive context_window + valid upstream reference)
    let mut model_aliases = BTreeSet::new();
    for (idx, mc) in doc.model_contracts.iter().enumerate() {
        let alias = mc.alias.trim();
        if alias.is_empty() {
            errors.push(format!("model_contracts[{idx}].alias must not be empty"));
        } else if !model_aliases.insert(alias.to_string()) {
            errors.push(format!("duplicate model_contracts alias '{alias}'"));
        }
        if mc.upstream_model.trim().is_empty() {
            errors.push(format!(
                "model_contracts[{idx}] ('{alias}') upstream_model must not be empty"
            ));
        }
        if !upstream_ids.contains(mc.upstream_id.trim()) {
            errors.push(format!(
                "model_contracts[{idx}] ('{alias}') references unknown upstream_id '{}'",
                mc.upstream_id
            ));
        }
        if mc.context_window == 0 {
            errors.push(format!(
                "model_contracts[{idx}] ('{alias}') context_window must be > 0"
            ));
        }
        if let Some(budget) = mc.daily_budget_usd
            && (!budget.is_finite() || budget < 0.0)
        {
            errors.push(format!(
                "model_contracts[{idx}] ('{alias}') daily_budget_usd ({budget}) must be a finite number >= 0.0"
            ));
        }
    }

    // 5. Nodes (unique IDs + safe URL if scheme present)
    let mut node_ids = BTreeSet::new();
    for (idx, node) in doc.nodes.iter().enumerate() {
        let id = node.id.trim();
        if id.is_empty() {
            errors.push(format!("nodes[{idx}].id must not be empty"));
        } else if !node_ids.insert(id.to_string()) {
            errors.push(format!("duplicate nodes id '{id}'"));
        }
        if let Some(ref addr) = node.address
            && addr.contains("://")
            && let Err(e) = validate_safe_http_url(addr, &format!("nodes[{idx}].address"))
        {
            errors.push(e);
        }
    }

    // 6. Ingress routes (unique IDs & host+path + safe target_url)
    let mut route_ids = BTreeSet::new();
    let mut route_host_paths = BTreeSet::new();
    for (idx, route) in doc.ingress_routes.iter().enumerate() {
        let id = route.id.trim();
        if id.is_empty() {
            errors.push(format!("ingress_routes[{idx}].id must not be empty"));
        } else if !route_ids.insert(id.to_string()) {
            errors.push(format!("duplicate ingress_routes id '{id}'"));
        }
        if route.host.trim().is_empty() {
            errors.push(format!("ingress_routes[{idx}].host must not be empty"));
        }
        if !route.path_prefix.starts_with('/') {
            errors.push(format!(
                "ingress_routes[{idx}].path_prefix '{}' must start with '/'",
                route.path_prefix
            ));
        }
        let key = (
            route.host.trim().to_ascii_lowercase(),
            normalize_route_path(&route.path_prefix),
        );
        if !route_host_paths.insert(key.clone()) {
            errors.push(format!(
                "duplicate ingress_routes entry for host '{}' and path '{}'",
                key.0, key.1
            ));
        }
        if let Err(e) = validate_safe_http_url(
            &route.target_url,
            &format!("ingress_routes[{idx}].target_url"),
        ) {
            errors.push(e);
        }
    }

    errors
}
