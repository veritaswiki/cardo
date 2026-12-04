//! Lock-free multi-tenant Yang route table (`ArcSwap<TenantRouteTable>`),
//! per-workspace compiled `DefaultAiPipe` runtimes, scoped PAT authorization helpers,
//! isolated tenant snapshot builders, and bounded in-memory login rate limiter.

use crate::store::{ActiveApiTokenRow, WorkspaceRow};
use cardo_core::CARDO_VERSION;
use cardo_core::config::{AiPipeConfig, AiUpstreamConfig, CardoConfig, path_matches_prefix};
use cardo_core::crypto::{hash_token_sha256_hex, sha256_hex};
use cardo_core::model::{
    AiConnectSnapshot, HealthStatus, HubSnapshot, IngressRouteView, ModuleStatusView,
    NetworkSnapshot, NodeSource, NodeStatus, PortalAccessBadge, PortalGroupView, PortalServiceView,
    ProbeHeartbeat, Severity, UpdateStatusView, WorkspaceResourcesDoc,
};
use cardo_core::module::{AiPipeSlot, Capability, ModuleManifest, SlotKind, VaultRefSlot};
use cardo_modules::portal::select_optimal_access;
use cardo_modules::{AiPipeSnippetContext, DefaultAiPipe};
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Compiled lock-free runtime for a single tenant workspace.
pub struct TenantRuntime {
    pub workspace_id: String,
    pub workspace_slug: String,
    pub workspace_name: String,
    pub is_personal: bool,
    pub resources: WorkspaceResourcesDoc,
    pub resources_sha256: String,
    pub ai_pipe: Arc<DefaultAiPipe>,
    pub upstreams_by_id: HashMap<String, AiUpstreamConfig>,
}

impl TenantRuntime {
    pub fn from_workspace_row(
        row: &WorkspaceRow,
        base_cfg: &CardoConfig,
        vault: Arc<dyn VaultRefSlot>,
    ) -> Self {
        let resources: WorkspaceResourcesDoc =
            if row.resources_json.trim().is_empty() || row.resources_json.trim() == "{}" {
                WorkspaceResourcesDoc::default()
            } else {
                serde_json::from_str(&row.resources_json).unwrap_or_default()
            };
        let resources_sha256 = sha256_hex(row.resources_json.as_bytes());

        let upstreams_by_id: HashMap<String, AiUpstreamConfig> = resources
            .ai_upstreams
            .iter()
            .map(|u| (u.id.clone(), u.clone()))
            .collect();

        let ai_pipe_cfg = AiPipeConfig {
            upstreams: resources.ai_upstreams.clone(),
            mcp_profiles: resources.mcp_profiles.clone(),
            model_aliases: resources.model_contracts.clone(),
        };

        let base_public = base_cfg
            .identity
            .accounts
            .public_base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/').to_string())
            .unwrap_or_else(|| {
                AiPipeSnippetContext::from_config(base_cfg)
                    .public_base_url
                    .trim_end_matches('/')
                    .to_string()
            });
        let snippet_ctx = AiPipeSnippetContext {
            public_base_url: format!("{base_public}/w/{}", row.slug),
            control_mcp_path: base_cfg.control_mcp.path.clone(),
        };

        let manifest = ModuleManifest {
            id: format!("cardo.tenant.ai_pipe.{}", row.id),
            version: CARDO_VERSION.to_string(),
            slot: SlotKind::AiPipe,
            sha256: resources_sha256.clone(),
            ed25519_sig: String::new(),
            capabilities: vec![
                Capability::ReadConfig,
                Capability::ReadSecretsRef,
                Capability::InspectTraffic,
                Capability::ModifyHeaders,
                Capability::EnforceToolPolicy,
                Capability::RouteModels,
            ],
            description: format!("Tenant AiPipe runtime for workspace {}", row.slug),
            builtin: true,
        };

        let ai_pipe = Arc::new(DefaultAiPipe::new(
            manifest,
            ai_pipe_cfg,
            snippet_ctx,
            vault,
        ));

        Self {
            workspace_id: row.id.clone(),
            workspace_slug: row.slug.clone(),
            workspace_name: row.name.clone(),
            is_personal: row.is_personal,
            resources,
            resources_sha256,
            ai_pipe,
            upstreams_by_id,
        }
    }

    pub fn build_hub_snapshot(
        &self,
        active_streams: usize,
        dropped_events: u64,
        modules: Vec<ModuleStatusView>,
        update: UpdateStatusView,
    ) -> HubSnapshot {
        let now = Utc::now();
        let mut overall = Severity::Ok;
        let groups: Vec<PortalGroupView> = self
            .resources
            .portal_groups
            .iter()
            .map(|g| {
                let services = g
                    .services
                    .iter()
                    .map(|svc| {
                        let (url, fallback_url, access_badge) = select_optimal_access(svc, false);
                        let (health, issue_badge) = if access_badge == PortalAccessBadge::Offline {
                            overall = Severity::max_severity(overall, Severity::Warn);
                            (
                                HealthStatus::Unhealthy,
                                Some("no endpoint URL configured".to_string()),
                            )
                        } else {
                            (HealthStatus::Healthy, None)
                        };
                        PortalServiceView {
                            id: svc.id.clone(),
                            name: svc.name.clone(),
                            group: g.id.clone(),
                            url,
                            fallback_url,
                            access_badge,
                            health,
                            latency_ms: None,
                            issue_badge,
                            endpoint_id: svc.endpoint_id.clone(),
                        }
                    })
                    .collect();
                PortalGroupView {
                    id: g.id.clone(),
                    title: g.title.clone(),
                    services,
                }
            })
            .collect();

        HubSnapshot {
            version: CARDO_VERSION.to_string(),
            generated_at: now,
            overall,
            active_streams,
            dropped_events,
            alerts: Vec::new(),
            groups,
            modules,
            update,
            workspace_id: Some(self.workspace_id.clone()),
        }
    }

    pub fn build_network_snapshot(
        &self,
        tenant_heartbeats: &HashMap<String, (ProbeHeartbeat, DateTime<Utc>)>,
        stale_after_secs: u64,
    ) -> NetworkSnapshot {
        let now = Utc::now();
        let mut nodes: Vec<NodeStatus> = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();

        for declared in &self.resources.nodes {
            seen_ids.insert(declared.id.clone());
            if let Some((hb, received_at)) = tenant_heartbeats.get(&declared.id) {
                let age_secs = now.signed_duration_since(*received_at).num_seconds().max(0) as u64;
                let fresh = age_secs <= stale_after_secs;
                nodes.push(NodeStatus {
                    id: declared.id.clone(),
                    display_name: declared.display_name.clone(),
                    role: declared.role.clone(),
                    source: NodeSource::Probe,
                    reachable: fresh,
                    tailscale_ip: hb
                        .tailscale_ip
                        .clone()
                        .or_else(|| declared.tailscale_ip.clone()),
                    tailscale_relay: None,
                    rtt_ms: None,
                    cpu_cores: Some(hb.cpu_cores),
                    cpu_user_pct: Some(hb.cpu_user_pct),
                    cpu_system_pct: Some(hb.cpu_system_pct),
                    cpu_steal_pct: Some(hb.cpu_steal_pct),
                    load_1m: Some(hb.load_1m),
                    mem_used_mib: Some(hb.mem_used_mib),
                    mem_total_mib: Some(hb.mem_total_mib),
                    uptime_secs: Some(hb.uptime_secs),
                    disks: hb.disks.clone(),
                    services: hb.services.clone(),
                    rss_kib: hb.rss_kib,
                    last_seen: *received_at,
                    error: if fresh {
                        None
                    } else {
                        Some(format!("probe heartbeat stale ({age_secs}s ago)"))
                    },
                });
            } else {
                nodes.push(NodeStatus {
                    id: declared.id.clone(),
                    display_name: declared.display_name.clone(),
                    role: declared.role.clone(),
                    source: NodeSource::Inventory,
                    reachable: false,
                    tailscale_ip: declared.tailscale_ip.clone(),
                    tailscale_relay: None,
                    rtt_ms: None,
                    cpu_cores: None,
                    cpu_user_pct: None,
                    cpu_system_pct: None,
                    cpu_steal_pct: None,
                    load_1m: None,
                    mem_used_mib: None,
                    mem_total_mib: None,
                    uptime_secs: None,
                    disks: Vec::new(),
                    services: Vec::new(),
                    rss_kib: None,
                    last_seen: now,
                    error: Some("awaiting probe heartbeat".to_string()),
                });
            }
        }

        // Also include any tenant-scoped heartbeats whose node_id wasn't pre-declared.
        for (node_id, (hb, received_at)) in tenant_heartbeats {
            if seen_ids.contains(node_id) {
                continue;
            }
            let age_secs = now.signed_duration_since(*received_at).num_seconds().max(0) as u64;
            let fresh = age_secs <= stale_after_secs;
            nodes.push(NodeStatus {
                id: hb.node_id.clone(),
                display_name: hb.hostname.clone(),
                role: hb.role.clone(),
                source: NodeSource::Probe,
                reachable: fresh,
                tailscale_ip: hb.tailscale_ip.clone(),
                tailscale_relay: None,
                rtt_ms: None,
                cpu_cores: Some(hb.cpu_cores),
                cpu_user_pct: Some(hb.cpu_user_pct),
                cpu_system_pct: Some(hb.cpu_system_pct),
                cpu_steal_pct: Some(hb.cpu_steal_pct),
                load_1m: Some(hb.load_1m),
                mem_used_mib: Some(hb.mem_used_mib),
                mem_total_mib: Some(hb.mem_total_mib),
                uptime_secs: Some(hb.uptime_secs),
                disks: hb.disks.clone(),
                services: hb.services.clone(),
                rss_kib: hb.rss_kib,
                last_seen: *received_at,
                error: if fresh {
                    None
                } else {
                    Some(format!("probe heartbeat stale ({age_secs}s ago)"))
                },
            });
        }
        nodes.sort_by(|a, b| a.id.cmp(&b.id));

        let ingress_routes: Vec<IngressRouteView> = self
            .resources
            .ingress_routes
            .iter()
            .map(|r| IngressRouteView {
                id: r.id.clone(),
                public_host: r.host.clone(),
                path_prefix: r.path_prefix.clone(),
                exposure: r.exposure,
                auth_mode: r.auth_mode.as_str().to_string(),
                target: r.target_url.clone(),
                health: HealthStatus::Unknown,
                latency_ms: None,
                track: r.track.clone(),
            })
            .collect();

        NetworkSnapshot {
            generated_at: now,
            tailscale_online: false,
            tailscale_self_ip: None,
            nodes,
            ingress_routes,
            tailscale_exposures: Vec::new(),
            workspace_id: Some(self.workspace_id.clone()),
        }
    }

    pub fn build_ai_connect_snapshot(&self) -> AiConnectSnapshot {
        let mut snap = self.ai_pipe.ai_connect_snapshot(Vec::new(), false);
        snap.workspace_id = Some(self.workspace_id.clone());
        snap
    }
}

/// Lock-free PAT lookup entry held inside `ArcSwap<TenantRouteTable>`.
#[derive(Debug, Clone)]
pub struct TenantTokenEntry {
    pub token_id: String,
    pub workspace_id: String,
    pub workspace_slug: String,
    pub user_id: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub allowed_routes: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl TenantTokenEntry {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|exp| exp <= now)
    }

    pub fn permits_route(&self, inner_path: &str, full_path: &str) -> bool {
        if self.allowed_routes.is_empty() {
            return true;
        }
        self.allowed_routes.iter().any(|allowed| {
            path_matches_prefix(inner_path, allowed) || path_matches_prefix(full_path, allowed)
        })
    }

    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes
            .iter()
            .any(|s| s == "*" || s.eq_ignore_ascii_case(scope))
    }

    pub fn permits_mcp(&self) -> bool {
        if self.scopes.is_empty() {
            return false;
        }
        self.scopes.iter().any(|s| {
            let low = s.to_ascii_lowercase();
            low == "*" || low.starts_with("mcp:")
        })
    }

    pub fn permits_models(&self) -> bool {
        if self.scopes.is_empty() {
            return false;
        }
        self.scopes.iter().any(|s| {
            let low = s.to_ascii_lowercase();
            low == "*" || low.starts_with("models:")
        })
    }
}

/// Immutable Yang-plane tenant routing table atomically swapped by Yin whenever
/// workspaces, resources, or scoped API tokens change.
#[derive(Default)]
pub struct TenantRouteTable {
    pub workspaces_by_slug: HashMap<String, Arc<TenantRuntime>>,
    pub workspaces_by_id: HashMap<String, Arc<TenantRuntime>>,
    pub tokens_by_hash: HashMap<String, TenantTokenEntry>,
}

impl TenantRouteTable {
    pub fn build(
        workspaces: &[WorkspaceRow],
        tokens: &[ActiveApiTokenRow],
        base_cfg: &CardoConfig,
        vault: Arc<dyn VaultRefSlot>,
    ) -> Self {
        let mut workspaces_by_slug = HashMap::with_capacity(workspaces.len());
        let mut workspaces_by_id = HashMap::with_capacity(workspaces.len());
        for row in workspaces {
            let rt = Arc::new(TenantRuntime::from_workspace_row(
                row,
                base_cfg,
                Arc::clone(&vault),
            ));
            workspaces_by_slug.insert(row.slug.clone(), Arc::clone(&rt));
            workspaces_by_id.insert(row.id.clone(), rt);
        }

        let mut tokens_by_hash = HashMap::with_capacity(tokens.len());
        for tok in tokens {
            if !workspaces_by_id.contains_key(&tok.workspace_id) {
                continue;
            }
            tokens_by_hash.insert(
                tok.token_hash.clone(),
                TenantTokenEntry {
                    token_id: tok.id.clone(),
                    workspace_id: tok.workspace_id.clone(),
                    workspace_slug: tok.workspace_slug.clone(),
                    user_id: tok.user_id.clone(),
                    name: tok.name.clone(),
                    scopes: tok.scopes.clone(),
                    allowed_routes: tok.allowed_routes.clone(),
                    expires_at: tok.expires_at,
                },
            );
        }

        Self {
            workspaces_by_slug,
            workspaces_by_id,
            tokens_by_hash,
        }
    }

    pub fn resolve_pat(&self, raw_token: &str) -> Option<&TenantTokenEntry> {
        let trimmed = raw_token.trim();
        if !trimmed.starts_with("cardo_pat_") {
            return None;
        }
        let digest = hash_token_sha256_hex(trimmed);
        let entry = self.tokens_by_hash.get(&digest)?;
        if entry.is_expired(Utc::now()) {
            return None;
        }
        Some(entry)
    }
}

/// Memory-bounded in-memory sliding-window rate limiter protecting `/api/auth/login`
/// against brute-force password guessing (`429 Too Many Requests`).
pub struct LoginRateLimiter {
    window: Duration,
    max_failures: usize,
    max_keys: usize,
    attempts: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        Self::new(Duration::from_secs(60), 5, 4096)
    }
}

impl LoginRateLimiter {
    pub fn new(window: Duration, max_failures: usize, max_keys: usize) -> Self {
        Self {
            window,
            max_failures: max_failures.max(1),
            max_keys: max_keys.max(16),
            attempts: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_allowed(&self, key: &str) -> std::result::Result<(), u64> {
        let now = Instant::now();
        let norm = key.trim().to_ascii_lowercase();
        let mut guard = self
            .attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(q) = guard.get_mut(&norm) else {
            return Ok(());
        };
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= self.window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.max_failures {
            let retry_after = q
                .front()
                .map(|oldest| {
                    self.window
                        .saturating_sub(now.duration_since(*oldest))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(60);
            return Err(retry_after);
        }
        if q.is_empty() {
            guard.remove(&norm);
        }
        Ok(())
    }

    pub fn record_failure(&self, key: &str) {
        let now = Instant::now();
        let norm = key.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return;
        }
        let mut guard = self
            .attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // Prune expired queues when approaching memory cap.
        if guard.len() >= self.max_keys && !guard.contains_key(&norm) {
            guard.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.duration_since(front) >= self.window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            while guard.len() >= self.max_keys {
                let oldest_key = guard
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(now))
                    .map(|(k, _)| k.clone());
                match oldest_key {
                    Some(k) => {
                        guard.remove(&k);
                    }
                    None => break,
                }
            }
        }

        let q = guard.entry(norm).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= self.window {
                q.pop_front();
            } else {
                break;
            }
        }
        q.push_back(now);
    }

    pub fn record_success(&self, key: &str) {
        let norm = key.trim().to_ascii_lowercase();
        let mut guard = self
            .attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(&norm);
    }
}
