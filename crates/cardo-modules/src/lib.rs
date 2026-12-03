//! `cardo-modules` — Frozen public facade for the dual-slot hot-swappable
//! `ModuleRegistry`, `DualSlot<T>`, `InflightGuard<T>`, and `CardoModules`.
//!
//! **Wave 1 -> Wave 2 Contract**:
//! - In Wave 1 (`core-architect`), this file locks the exact public API
//!   (`CardoModules`, `ModuleRegistry`, `DualSlot`, `SlotEntry`, `InflightGuard`,
//!   `build_default_modules`) with minimal compilable stub slot implementations so
//!   Wave 2 `kernel-probe-engineer` and `modules-engineer` can develop in parallel
//!   with zero cross-crate API drift.
//! - In Wave 2 (`modules-engineer`), replace the internal stub implementations
//!   with production Bagua 8-slot modules (`registry.rs`, `sandbox.rs`,
//!   `identity.rs`, `vault_ref.rs`, `ingress.rs`, `mesh.rs`, `ai_pipe.rs`,
//!   `portal.rs`, `ledger.rs`, `control_mcp.rs`) while preserving the public
//!   `CardoModules`, `ModuleRegistry`, `DualSlot`, `InflightGuard`, and
//!   `build_default_modules` signatures.

use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use cardo_core::CARDO_VERSION;
use cardo_core::config::{CardoConfig, McpProfileConfig, SecretRef};
use cardo_core::crypto::sha256_hex;
use cardo_core::model::{
    AiConnectSnapshot, AlertBannerItem, ControlPlanSummary, DiagnosticBundle, ErrorClass,
    HubSnapshot, IngressRouteView, LogQuery, LogsResponse, ModuleStatusView, NetworkSnapshot,
    NodeSource, NodeStatus, PortalGroupView, ProbeHeartbeat, ProbeLogBatch, Severity, StreamEvent,
    TailscaleExposure, UpdateStatusView,
};
use cardo_core::module::{
    AiPipeSlot, ApplyReceipt, AuthError, AuthPrincipal, AuthRequest, Capability, ControlMcpCall,
    ControlMcpResult, ControlMcpSlot, IdentitySlot, IngressSlot, LedgerSlot, McpInspectDecision,
    McpResponseRewrite, MeshSlot, ModelRouteDecision, ModelRouteRequest, ModuleManifest,
    OAuthHttpResponse, PlanReceipt, PortalSlot, RollbackReceipt, RuntimeContext, SlotHealth,
    SlotKind, SlotLifecycleState, VaultRefSlot, verify_manifest_signature,
};
use cardo_core::redact::{redact_json_value, redact_text};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

// ---------------------------------------------------------------------------
// Dual-Slot Hot-Swap Container & RAII Inflight Guard
// ---------------------------------------------------------------------------

/// A single active or staged slot instance with an atomic inflight request counter.
pub struct SlotEntry<T: ?Sized> {
    pub module: Arc<T>,
    pub manifest: ModuleManifest,
    pub state: SlotLifecycleState,
    pub inflight: AtomicUsize,
    pub switched_at: DateTime<Utc>,
}

/// RAII guard returned by `DualSlot::acquire()`. Derefs to `&T` and atomically
/// decrements the entry's inflight counter when dropped, allowing graceful drain.
pub struct InflightGuard<T: ?Sized> {
    entry: Arc<SlotEntry<T>>,
}

impl<T: ?Sized> Deref for InflightGuard<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        self.entry.module.as_ref()
    }
}

impl<T: ?Sized> Drop for InflightGuard<T> {
    fn drop(&mut self) {
        self.entry.inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Lock-free Blue/Green capability slot (`ArcSwap` active pointer + staging + rollback).
pub struct DualSlot<T: ?Sized> {
    slot: SlotKind,
    active: ArcSwap<SlotEntry<T>>,
    staging: RwLock<Option<Arc<SlotEntry<T>>>>,
    previous: RwLock<Option<Arc<SlotEntry<T>>>>,
}

impl<T: ?Sized> DualSlot<T> {
    pub fn new(slot: SlotKind, module: Arc<T>, manifest: ModuleManifest) -> Self {
        let entry = Arc::new(SlotEntry {
            module,
            manifest,
            state: SlotLifecycleState::Active,
            inflight: AtomicUsize::new(0),
            switched_at: Utc::now(),
        });
        Self {
            slot,
            active: ArcSwap::from(entry),
            staging: RwLock::new(None),
            previous: RwLock::new(None),
        }
    }

    /// Lock-free hot-path acquisition with RAII inflight tracking.
    pub fn acquire(&self) -> InflightGuard<T> {
        let entry = self.active.load_full();
        entry.inflight.fetch_add(1, Ordering::AcqRel);
        InflightGuard { entry }
    }

    pub fn active_manifest(&self) -> ModuleManifest {
        self.active.load().manifest.clone()
    }

    pub fn inflight_count(&self) -> usize {
        self.active.load().inflight.load(Ordering::Acquire)
    }

    /// Stages a verified replacement module for this slot.
    pub fn stage(&self, module: Arc<T>, manifest: ModuleManifest) -> Result<()> {
        if manifest.slot != self.slot {
            bail!(
                "manifest slot mismatch: expected {:?}, got {:?}",
                self.slot,
                manifest.slot
            );
        }
        let staged = Arc::new(SlotEntry {
            module,
            manifest,
            state: SlotLifecycleState::Staging,
            inflight: AtomicUsize::new(0),
            switched_at: Utc::now(),
        });
        let mut guard = self
            .staging
            .write()
            .map_err(|_| anyhow::anyhow!("staging lock poisoned"))?;
        *guard = Some(staged);
        Ok(())
    }

    /// Atomically swaps the staged module into active and returns the previous
    /// `SlotEntry` so the caller can await `old.inflight == 0` drain.
    pub fn commit_staged(&self) -> Result<Arc<SlotEntry<T>>> {
        let staged = {
            let mut guard = self
                .staging
                .write()
                .map_err(|_| anyhow::anyhow!("staging lock poisoned"))?;
            guard
                .take()
                .ok_or_else(|| anyhow::anyhow!("no staged module for slot {:?}", self.slot))?
        };
        let promoted = Arc::new(SlotEntry {
            module: Arc::clone(&staged.module),
            manifest: staged.manifest.clone(),
            state: SlotLifecycleState::Active,
            inflight: AtomicUsize::new(0),
            switched_at: Utc::now(),
        });
        let old = self.active.swap(promoted);
        let mut prev_guard = self
            .previous
            .write()
            .map_err(|_| anyhow::anyhow!("previous lock poisoned"))?;
        *prev_guard = Some(Arc::clone(&old));
        Ok(old)
    }

    /// Rolls back the active slot to the previous implementation.
    pub fn rollback(&self) -> Result<()> {
        let prev = {
            let mut guard = self
                .previous
                .write()
                .map_err(|_| anyhow::anyhow!("previous lock poisoned"))?;
            guard
                .take()
                .ok_or_else(|| anyhow::anyhow!("no previous module available for rollback"))?
        };
        let restored = Arc::new(SlotEntry {
            module: Arc::clone(&prev.module),
            manifest: prev.manifest.clone(),
            state: SlotLifecycleState::RolledBack,
            inflight: AtomicUsize::new(0),
            switched_at: Utc::now(),
        });
        self.active.store(restored);
        Ok(())
    }

    pub fn status_view(&self, health: SlotHealth) -> ModuleStatusView {
        let cur = self.active.load();
        ModuleStatusView {
            slot: self.slot,
            module_id: cur.manifest.id.clone(),
            version: cur.manifest.version.clone(),
            builtin: cur.manifest.builtin,
            state: cur.state,
            health,
            inflight: cur.inflight.load(Ordering::Acquire),
            capabilities: cur.manifest.capabilities.clone(),
            last_switched_at: Some(cur.switched_at),
        }
    }
}

// ---------------------------------------------------------------------------
// Frozen Public Facade: ModuleRegistry & CardoModules
// ---------------------------------------------------------------------------

/// Registry holding all 8 orthogonal Bagua dual-slots.
pub struct ModuleRegistry {
    pub identity: DualSlot<dyn IdentitySlot>,
    pub vault_ref: DualSlot<dyn VaultRefSlot>,
    pub ingress: DualSlot<dyn IngressSlot>,
    pub mesh: DualSlot<dyn MeshSlot>,
    pub ai_pipe: DualSlot<dyn AiPipeSlot>,
    pub portal: DualSlot<dyn PortalSlot>,
    pub ledger: DualSlot<dyn LedgerSlot>,
    pub control_mcp: DualSlot<dyn ControlMcpSlot>,
}

impl ModuleRegistry {
    pub fn status_views(&self) -> Vec<ModuleStatusView> {
        vec![
            self.identity.status_view(self.identity.acquire().health()),
            self.vault_ref
                .status_view(self.vault_ref.acquire().health()),
            self.ingress.status_view(self.ingress.acquire().health()),
            self.mesh.status_view(self.mesh.acquire().health()),
            self.ai_pipe.status_view(self.ai_pipe.acquire().health()),
            self.portal.status_view(self.portal.acquire().health()),
            self.ledger.status_view(self.ledger.acquire().health()),
            self.control_mcp
                .status_view(self.control_mcp.acquire().health()),
        ]
    }

    /// Verifies a third-party/external module manifest signature before staging.
    pub fn verify_manifest(pubkey_hex: &str, manifest: &ModuleManifest) -> Result<()> {
        verify_manifest_signature(pubkey_hex, manifest)
    }
}

/// Primary handle shared by `cardo-kernel` (stored inside `ArcSwap<RuntimeState>`).
#[derive(Clone)]
pub struct CardoModules {
    registry: Arc<ModuleRegistry>,
}

impl CardoModules {
    pub fn new(registry: ModuleRegistry) -> Self {
        Self {
            registry: Arc::new(registry),
        }
    }

    pub fn registry(&self) -> &Arc<ModuleRegistry> {
        &self.registry
    }

    pub fn identity(&self) -> InflightGuard<dyn IdentitySlot> {
        self.registry.identity.acquire()
    }

    pub fn vault_ref(&self) -> InflightGuard<dyn VaultRefSlot> {
        self.registry.vault_ref.acquire()
    }

    pub fn ingress(&self) -> InflightGuard<dyn IngressSlot> {
        self.registry.ingress.acquire()
    }

    pub fn mesh(&self) -> InflightGuard<dyn MeshSlot> {
        self.registry.mesh.acquire()
    }

    pub fn ai_pipe(&self) -> InflightGuard<dyn AiPipeSlot> {
        self.registry.ai_pipe.acquire()
    }

    pub fn portal(&self) -> InflightGuard<dyn PortalSlot> {
        self.registry.portal.acquire()
    }

    pub fn ledger(&self) -> InflightGuard<dyn LedgerSlot> {
        self.registry.ledger.acquire()
    }

    pub fn control_mcp(&self) -> InflightGuard<dyn ControlMcpSlot> {
        self.registry.control_mcp.acquire()
    }

    pub fn status_views(&self) -> Vec<ModuleStatusView> {
        self.registry.status_views()
    }
}

/// Builds the default 8-slot Bagua module registry for `config` and `data_dir`.
///
/// Wave 1 provides minimal compilable stubs; Wave 2 `modules-engineer` replaces
/// the internals with production implementations behind this identical signature.
pub fn build_default_modules(config: &CardoConfig, data_dir: PathBuf) -> Result<CardoModules> {
    let _ = &data_dir;
    let id_manifest = builtin_manifest(
        "cardo.builtin.identity",
        SlotKind::Identity,
        vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        "Builtin Identity federation slot",
    );
    let vault_manifest = builtin_manifest(
        "cardo.builtin.vault_ref",
        SlotKind::VaultRef,
        vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        "Builtin VaultRef secret-reference and redaction slot",
    );
    let ingress_manifest = builtin_manifest(
        "cardo.builtin.ingress",
        SlotKind::Ingress,
        vec![Capability::ReadConfig, Capability::NetworkProbe],
        "Builtin Ingress public edge route slot",
    );
    let mesh_manifest = builtin_manifest(
        "cardo.builtin.mesh",
        SlotKind::Mesh,
        vec![
            Capability::ReadConfig,
            Capability::ReadTelemetry,
            Capability::ReadTailscale,
        ],
        "Builtin Mesh Tailscale & host/probe telemetry slot",
    );
    let ai_pipe_manifest = builtin_manifest(
        "cardo.builtin.ai_pipe",
        SlotKind::AiPipe,
        vec![
            Capability::ReadConfig,
            Capability::InspectTraffic,
            Capability::ModifyHeaders,
            Capability::EnforceToolPolicy,
            Capability::RouteModels,
        ],
        "Builtin AiPipe virtual MCP and model contract slot",
    );
    let portal_manifest = builtin_manifest(
        "cardo.builtin.portal",
        SlotKind::Portal,
        vec![Capability::ReadConfig, Capability::NetworkProbe],
        "Builtin Portal unified desktop directory slot",
    );
    let ledger_manifest = builtin_manifest(
        "cardo.builtin.ledger",
        SlotKind::Ledger,
        vec![
            Capability::ReadConfig,
            Capability::ReadLogs,
            Capability::WriteLogs,
        ],
        "Builtin Ledger unified redacted log pipeline slot",
    );
    let control_manifest = builtin_manifest(
        "cardo.builtin.control_mcp",
        SlotKind::ControlMcp,
        vec![
            Capability::ReadConfig,
            Capability::ProposeConfig,
            Capability::ApplyConfig,
            Capability::ReadLogs,
        ],
        "Builtin ControlMcp 3-tier AI ops slot",
    );

    let registry = ModuleRegistry {
        identity: DualSlot::new(
            SlotKind::Identity,
            Arc::new(StubIdentity {
                manifest: id_manifest.clone(),
            }),
            id_manifest,
        ),
        vault_ref: DualSlot::new(
            SlotKind::VaultRef,
            Arc::new(StubVaultRef {
                manifest: vault_manifest.clone(),
            }),
            vault_manifest,
        ),
        ingress: DualSlot::new(
            SlotKind::Ingress,
            Arc::new(StubIngress {
                manifest: ingress_manifest.clone(),
            }),
            ingress_manifest,
        ),
        mesh: DualSlot::new(
            SlotKind::Mesh,
            Arc::new(StubMesh {
                manifest: mesh_manifest.clone(),
                node_id: config.mesh.node_id.clone(),
            }),
            mesh_manifest,
        ),
        ai_pipe: DualSlot::new(
            SlotKind::AiPipe,
            Arc::new(StubAiPipe {
                manifest: ai_pipe_manifest.clone(),
                control_mcp_path: config.control_mcp.path.clone(),
            }),
            ai_pipe_manifest,
        ),
        portal: DualSlot::new(
            SlotKind::Portal,
            Arc::new(StubPortal {
                manifest: portal_manifest.clone(),
            }),
            portal_manifest,
        ),
        ledger: DualSlot::new(
            SlotKind::Ledger,
            Arc::new(StubLedger {
                manifest: ledger_manifest.clone(),
            }),
            ledger_manifest,
        ),
        control_mcp: DualSlot::new(
            SlotKind::ControlMcp,
            Arc::new(StubControlMcp {
                manifest: control_manifest.clone(),
            }),
            control_manifest,
        ),
    };

    Ok(CardoModules::new(registry))
}

fn builtin_manifest(
    id: &str,
    slot: SlotKind,
    capabilities: Vec<Capability>,
    description: &str,
) -> ModuleManifest {
    ModuleManifest {
        id: id.to_string(),
        version: CARDO_VERSION.to_string(),
        slot,
        sha256: sha256_hex(format!("{id}:{CARDO_VERSION}").as_bytes()),
        ed25519_sig: String::new(),
        capabilities,
        description: description.to_string(),
        builtin: true,
    }
}

// ---------------------------------------------------------------------------
// Minimal Wave 1 Stubs (Replaced by Wave 2 `modules-engineer`)
// ---------------------------------------------------------------------------

struct StubIdentity {
    manifest: ModuleManifest,
}

#[async_trait]
impl IdentitySlot for StubIdentity {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        SlotHealth::Healthy
    }

    async fn authenticate(
        &self,
        _req: &AuthRequest,
    ) -> std::result::Result<AuthPrincipal, AuthError> {
        Err(AuthError::MissingCredentials {
            www_authenticate: Some("Bearer realm=\"cardo\"".to_string()),
        })
    }

    async fn handle_oauth_endpoint(
        &self,
        _method: &str,
        _path: &str,
        _query: Option<&str>,
        _headers: &BTreeMap<String, String>,
        _body: &[u8],
    ) -> Result<Option<OAuthHttpResponse>> {
        Ok(None)
    }
}

struct StubVaultRef {
    manifest: ModuleManifest,
}

impl VaultRefSlot for StubVaultRef {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        SlotHealth::Healthy
    }

    fn resolve_secret(&self, _secret_ref: &SecretRef) -> Result<String> {
        bail!("vault_ref stub: replaced in Wave 2")
    }

    fn resolve_named(&self, _name: &str) -> Result<Option<String>> {
        Ok(None)
    }

    fn redact_text(&self, input: &str) -> String {
        redact_text(input)
    }

    fn redact_json(&self, value: &mut serde_json::Value) {
        redact_json_value(value);
    }
}

struct StubIngress {
    manifest: ModuleManifest,
}

#[async_trait]
impl IngressSlot for StubIngress {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        SlotHealth::Healthy
    }

    fn list_routes(&self) -> Vec<IngressRouteView> {
        Vec::new()
    }

    fn resolve_route(&self, _host: Option<&str>, _path: &str) -> Option<IngressRouteView> {
        None
    }

    async fn reconcile_status(&self) -> Result<Vec<IngressRouteView>> {
        Ok(Vec::new())
    }
}

struct StubMesh {
    manifest: ModuleManifest,
    node_id: String,
}

#[async_trait]
impl MeshSlot for StubMesh {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        SlotHealth::Healthy
    }

    async fn collect_local_node(&self) -> Result<NodeStatus> {
        Ok(NodeStatus {
            id: self.node_id.clone(),
            display_name: self.node_id.clone(),
            role: "hub".to_string(),
            source: NodeSource::Local,
            reachable: true,
            tailscale_ip: None,
            tailscale_relay: None,
            rtt_ms: Some(0.0),
            cpu_cores: Some(cardo_core::telemetry::read_cpu_cores()),
            cpu_user_pct: None,
            cpu_system_pct: None,
            cpu_steal_pct: None,
            load_1m: None,
            mem_used_mib: None,
            mem_total_mib: None,
            uptime_secs: None,
            disks: Vec::new(),
            services: Vec::new(),
            rss_kib: cardo_core::telemetry::read_self_rss_kib(),
            last_seen: Utc::now(),
            error: None,
        })
    }

    async fn collect_tailscale_exposures(
        &self,
    ) -> Result<(bool, Option<String>, Vec<TailscaleExposure>)> {
        Ok((false, None, Vec::new()))
    }

    fn ingest_probe_heartbeat(&self, _heartbeat: ProbeHeartbeat) -> Result<()> {
        Ok(())
    }

    async fn network_snapshot(
        &self,
        ingress_routes: Vec<IngressRouteView>,
    ) -> Result<NetworkSnapshot> {
        Ok(NetworkSnapshot {
            generated_at: Utc::now(),
            tailscale_online: false,
            tailscale_self_ip: None,
            nodes: vec![self.collect_local_node().await?],
            ingress_routes,
            tailscale_exposures: Vec::new(),
        })
    }
}

struct StubAiPipe {
    manifest: ModuleManifest,
    control_mcp_path: String,
}

impl AiPipeSlot for StubAiPipe {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        SlotHealth::Healthy
    }

    fn match_profile(&self, _path: &str) -> Option<McpProfileConfig> {
        None
    }

    fn inspect_mcp_request(
        &self,
        _profile_id: &str,
        _headers: &BTreeMap<String, String>,
        body: Option<&serde_json::Value>,
    ) -> McpInspectDecision {
        McpInspectDecision::Allow {
            forwarded_body: body.cloned(),
            stripped_headers: Vec::new(),
            injected_headers: BTreeMap::new(),
            tool_name: None,
        }
    }

    fn rewrite_mcp_response(
        &self,
        _profile_id: &str,
        body: serde_json::Value,
    ) -> McpResponseRewrite {
        McpResponseRewrite {
            body,
            truncated: false,
            original_tools_count: None,
            filtered_tools_count: None,
        }
    }

    fn truncate_text_response(&self, _profile_id: &str, raw: &str) -> (String, bool) {
        (raw.to_string(), false)
    }

    fn route_model(&self, _req: &ModelRouteRequest) -> ModelRouteDecision {
        ModelRouteDecision::Deny {
            err_class: ErrorClass::PolicyBlocked,
            http_status: 404,
            reason: "model routing stub: replaced in Wave 2".to_string(),
        }
    }

    fn ai_connect_snapshot(
        &self,
        recent_plans: Vec<ControlPlanSummary>,
        can_rollback: bool,
    ) -> AiConnectSnapshot {
        AiConnectSnapshot {
            generated_at: Utc::now(),
            mcp_profiles: Vec::new(),
            model_contracts: Vec::new(),
            client_snippets: Vec::new(),
            recent_plans,
            control_mcp_path: self.control_mcp_path.clone(),
            can_rollback,
        }
    }
}

struct StubPortal {
    manifest: ModuleManifest,
}

#[async_trait]
impl PortalSlot for StubPortal {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        SlotHealth::Healthy
    }

    fn resolve_groups(&self, _tailnet_available: bool) -> Vec<PortalGroupView> {
        Vec::new()
    }

    async fn build_hub_snapshot(
        &self,
        active_streams: usize,
        dropped_events: u64,
        alerts: Vec<AlertBannerItem>,
        modules: Vec<ModuleStatusView>,
        update: UpdateStatusView,
        tailnet_available: bool,
    ) -> Result<HubSnapshot> {
        Ok(HubSnapshot {
            version: CARDO_VERSION.to_string(),
            generated_at: Utc::now(),
            overall: Severity::Ok,
            active_streams,
            dropped_events,
            alerts,
            groups: self.resolve_groups(tailnet_available),
            modules,
            update,
        })
    }
}

struct StubLedger {
    manifest: ModuleManifest,
}

#[async_trait]
impl LedgerSlot for StubLedger {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        SlotHealth::Healthy
    }

    fn record_pulse(&self, _event: StreamEvent) -> Result<()> {
        Ok(())
    }

    fn ingest_probe_logs(&self, batch: ProbeLogBatch) -> Result<usize> {
        Ok(batch.records.len())
    }

    async fn query_logs(&self, _query: &LogQuery) -> Result<LogsResponse> {
        Ok(LogsResponse {
            generated_at: Utc::now(),
            total_matched: 0,
            truncated: false,
            available_sources: Vec::new(),
            entries: Vec::new(),
        })
    }

    async fn export_diagnostics(&self, ctx: &RuntimeContext) -> Result<DiagnosticBundle> {
        Ok(DiagnosticBundle {
            generated_at: Utc::now(),
            cardo_version: CARDO_VERSION.to_string(),
            overall: Severity::Ok,
            active_streams: ctx.active_streams,
            dropped_events: ctx.dropped_events,
            config_sha256: ctx.config.canonical_sha256().unwrap_or_default(),
            alerts: Vec::new(),
            nodes: Vec::new(),
            modules: ctx.modules.clone(),
            recent_errors: Vec::new(),
            recent_pulses: ctx.recent_pulses.clone(),
        })
    }
}

struct StubControlMcp {
    manifest: ModuleManifest,
}

#[async_trait]
impl ControlMcpSlot for StubControlMcp {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        SlotHealth::Healthy
    }

    async fn handle_call(
        &self,
        _call: &ControlMcpCall,
        _ctx: &RuntimeContext,
    ) -> Result<ControlMcpResult> {
        Ok(ControlMcpResult {
            ok: false,
            payload: serde_json::json!({ "error": "control_mcp stub: replaced in Wave 2" }),
            err_class: ErrorClass::Internal,
            mutated_config: None,
        })
    }

    async fn plan_config(
        &self,
        _current: &CardoConfig,
        _proposed_yaml: &str,
    ) -> Result<PlanReceipt> {
        bail!("control_mcp stub: replaced in Wave 2")
    }

    async fn apply_plan(
        &self,
        _plan_id: &str,
        _current: &CardoConfig,
    ) -> Result<(ApplyReceipt, CardoConfig)> {
        bail!("control_mcp stub: replaced in Wave 2")
    }

    async fn rollback(&self) -> Result<(RollbackReceipt, CardoConfig)> {
        bail!("control_mcp stub: replaced in Wave 2")
    }

    fn recent_plans(&self) -> Vec<ControlPlanSummary> {
        Vec::new()
    }

    fn can_rollback(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_modules_expose_all_eight_bagua_slots() {
        let cfg = CardoConfig::default();
        let mods = build_default_modules(&cfg, PathBuf::from("./data")).unwrap();
        let views = mods.status_views();
        assert_eq!(views.len(), 8);
        assert_eq!(mods.registry().identity.inflight_count(), 0);
        {
            let _guard = mods.identity();
            assert_eq!(mods.registry().identity.inflight_count(), 1);
        }
        assert_eq!(mods.registry().identity.inflight_count(), 0);

        // Verify DualSlot stage -> commit_staged -> rollback flow
        let mut next_manifest = mods.registry().portal.active_manifest();
        next_manifest.version = "0.2.0".to_string();
        let next_impl = Arc::new(StubPortal {
            manifest: next_manifest.clone(),
        });
        mods.registry()
            .portal
            .stage(next_impl, next_manifest)
            .unwrap();
        let old = mods.registry().portal.commit_staged().unwrap();
        assert_eq!(old.manifest.version, CARDO_VERSION);
        assert_eq!(mods.registry().portal.active_manifest().version, "0.2.0");
        mods.registry().portal.rollback().unwrap();
        assert_eq!(
            mods.registry().portal.active_manifest().version,
            CARDO_VERSION
        );
    }
}
