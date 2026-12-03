//! Bagua 8 orthogonal capability slots, Ed25519 manifest signing/verification,
//! default Deny-All capability sandbox guard, and frozen slot traits.

use crate::config::{CardoConfig, ConfigDiff, McpProfileConfig, SecretRef};
use crate::model::{
    AiConnectSnapshot, AlertBannerItem, ControlPlanSummary, DiagnosticBundle, ErrorClass,
    HubSnapshot, IngressRouteView, LogEntry, LogQuery, LogsResponse, ModuleStatusView,
    NetworkSnapshot, NodeStatus, PortalGroupView, ProbeHeartbeat, ProbeLogBatch, StreamEvent,
    TailscaleExposure, UpdateStatusView,
};
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

// ---------------------------------------------------------------------------
// Bagua 8 Orthogonal Slots & Capabilities (Default Deny-All)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotKind {
    /// 乾 — Identity federation (Amp JWT, OAuth 2.1, Static Bearer, Admin Session).
    Identity,
    /// 坤 — Secret references (`env:` / `file:` 0600) & redaction adapter.
    VaultRef,
    /// 震 — Public edge ingress (Cloudflare Tunnel / Access / dual-track routes).
    Ingress,
    /// 巽 — Private mesh (Tailscale exposures, local host metrics, edge probes).
    Mesh,
    /// 坎 — Agent traffic gate (virtual MCP tool pruning, bad-header strip, model contracts).
    AiPipe,
    /// 离 — Unified desktop portal directory & optimal-access resolver.
    Portal,
    /// 艮 — Unified log ledger (local units, tail files, probe logs, gateway pulses, diagnostics).
    Ledger,
    /// 兑 — AI control plane (`/cardo/mcp` L1 read / L2 plan / L3 apply & rollback).
    ControlMcp,
}

impl SlotKind {
    pub const fn all() -> [SlotKind; 8] {
        [
            Self::Identity,
            Self::VaultRef,
            Self::Ingress,
            Self::Mesh,
            Self::AiPipe,
            Self::Portal,
            Self::Ledger,
            Self::ControlMcp,
        ]
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::VaultRef => "vault_ref",
            Self::Ingress => "ingress",
            Self::Mesh => "mesh",
            Self::AiPipe => "ai_pipe",
            Self::Portal => "portal",
            Self::Ledger => "ledger",
            Self::ControlMcp => "control_mcp",
        }
    }

    pub const fn trigram_zh(self) -> &'static str {
        match self {
            Self::Identity => "乾",
            Self::VaultRef => "坤",
            Self::Ingress => "震",
            Self::Mesh => "巽",
            Self::AiPipe => "坎",
            Self::Portal => "离",
            Self::Ledger => "艮",
            Self::ControlMcp => "兑",
        }
    }

    pub const fn dual(self) -> Self {
        match self {
            Self::Identity => Self::VaultRef,
            Self::VaultRef => Self::Identity,
            Self::Ingress => Self::Mesh,
            Self::Mesh => Self::Ingress,
            Self::AiPipe => Self::Portal,
            Self::Portal => Self::AiPipe,
            Self::Ledger => Self::ControlMcp,
            Self::ControlMcp => Self::Ledger,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ReadConfig,
    ProposeConfig,
    ApplyConfig,
    ReadSecretsRef,
    ReadTelemetry,
    ReadLogs,
    WriteLogs,
    InspectTraffic,
    ModifyHeaders,
    EnforceToolPolicy,
    RouteModels,
    NetworkProbe,
    ReadTailscale,
    ManageUpdate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ModuleManifest {
    pub id: String,
    pub version: String,
    pub slot: SlotKind,
    pub sha256: String,
    pub ed25519_sig: String,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    pub description: String,
    #[serde(default)]
    pub builtin: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SlotHealth {
    #[default]
    Healthy,
    Degraded {
        reason: String,
    },
    Unhealthy {
        reason: String,
    },
}

impl SlotHealth {
    pub fn is_healthy(&self) -> bool {
        matches!(self, Self::Healthy)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotLifecycleState {
    #[default]
    Active,
    Staging,
    Draining,
    RolledBack,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ModuleMetadata {
    pub manifest: ModuleManifest,
    pub state: SlotLifecycleState,
    pub health: SlotHealth,
}

// ---------------------------------------------------------------------------
// Sandbox Guard (Default Deny-All Capability Enforcement)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("capability '{required:?}' denied for module '{module_id}' in slot '{slot:?}'")]
pub struct SandboxViolation {
    pub module_id: String,
    pub slot: SlotKind,
    pub required: Capability,
}

pub trait SandboxGuard: Send + Sync {
    fn module_id(&self) -> &str;
    fn slot(&self) -> SlotKind;
    fn granted_capabilities(&self) -> &[Capability];
    fn check_capability(&self, required: Capability) -> std::result::Result<(), SandboxViolation>;
}

/// Concrete default Deny-All capability guard constructed from a verified `ModuleManifest`.
#[derive(Debug, Clone)]
pub struct CapabilityGuard {
    module_id: String,
    slot: SlotKind,
    granted_list: Vec<Capability>,
    granted_set: BTreeSet<Capability>,
}

impl CapabilityGuard {
    pub fn from_manifest(manifest: &ModuleManifest) -> Self {
        let granted_set: BTreeSet<Capability> = manifest.capabilities.iter().copied().collect();
        let granted_list: Vec<Capability> = granted_set.iter().copied().collect();
        Self {
            module_id: manifest.id.clone(),
            slot: manifest.slot,
            granted_list,
            granted_set,
        }
    }

    pub fn deny_all(module_id: impl Into<String>, slot: SlotKind) -> Self {
        Self {
            module_id: module_id.into(),
            slot,
            granted_list: Vec::new(),
            granted_set: BTreeSet::new(),
        }
    }
}

impl SandboxGuard for CapabilityGuard {
    fn module_id(&self) -> &str {
        &self.module_id
    }

    fn slot(&self) -> SlotKind {
        self.slot
    }

    fn granted_capabilities(&self) -> &[Capability] {
        &self.granted_list
    }

    fn check_capability(&self, required: Capability) -> std::result::Result<(), SandboxViolation> {
        if self.granted_set.contains(&required) {
            Ok(())
        } else {
            Err(SandboxViolation {
                module_id: self.module_id.clone(),
                slot: self.slot,
                required,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Ed25519 Manifest & Artifact Signing / Verification Helpers
// ---------------------------------------------------------------------------

/// Generates a fresh Ed25519 signing key and its lowercase hex-encoded 32-byte public key.
pub fn generate_ed25519_keypair() -> (SigningKey, String) {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    (signing_key, pubkey_hex)
}

/// Validates and decodes a 32-byte lowercase/uppercase hex Ed25519 public key.
pub fn verify_ed25519_pubkey_hex(pubkey_hex: &str) -> Result<VerifyingKey> {
    let raw = hex::decode(pubkey_hex.trim())
        .with_context(|| "invalid hex encoding in Ed25519 public key")?;
    let bytes: [u8; 32] = raw.try_into().map_err(|_| {
        anyhow::anyhow!("Ed25519 public key must be exactly 32 bytes (64 hex chars)")
    })?;
    VerifyingKey::from_bytes(&bytes).context("invalid Ed25519 public key point")
}

/// Signs arbitrary bytes with an Ed25519 `SigningKey` and returns the 64-byte hex signature.
pub fn sign_ed25519_hex(signing_key: &SigningKey, payload: &[u8]) -> String {
    let sig = signing_key.sign(payload);
    hex::encode(sig.to_bytes())
}

/// Verifies a hex-encoded 64-byte Ed25519 signature strictly (`verify_strict`) over `payload`.
pub fn verify_ed25519_hex(pubkey_hex: &str, payload: &[u8], sig_hex: &str) -> Result<()> {
    let vk = verify_ed25519_pubkey_hex(pubkey_hex)?;
    let sig_raw =
        hex::decode(sig_hex.trim()).with_context(|| "invalid hex encoding in Ed25519 signature")?;
    let sig_bytes: [u8; 64] = sig_raw.try_into().map_err(|_| {
        anyhow::anyhow!("Ed25519 signature must be exactly 64 bytes (128 hex chars)")
    })?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(payload, &sig)
        .context("Ed25519 signature verification failed")
}

/// Deterministic canonical signing payload for a `ModuleManifest` (excludes `ed25519_sig`).
pub fn canonical_manifest_bytes(manifest: &ModuleManifest) -> Vec<u8> {
    #[derive(Serialize)]
    struct CanonicalManifest<'a> {
        id: &'a str,
        version: &'a str,
        slot: SlotKind,
        sha256: &'a str,
        capabilities: Vec<Capability>,
        description: &'a str,
        builtin: bool,
    }

    let mut caps: Vec<Capability> = manifest.capabilities.clone();
    caps.sort();
    caps.dedup();

    let canonical = CanonicalManifest {
        id: &manifest.id,
        version: &manifest.version,
        slot: manifest.slot,
        sha256: &manifest.sha256,
        capabilities: caps,
        description: &manifest.description,
        builtin: manifest.builtin,
    };

    let mut out = b"cardo-manifest-v1:".to_vec();
    if let Ok(json) = serde_json::to_vec(&canonical) {
        out.extend_from_slice(&json);
    }
    out
}

/// Produces the hex Ed25519 signature for a `ModuleManifest`.
pub fn sign_manifest_hex(signing_key: &SigningKey, manifest: &ModuleManifest) -> String {
    let payload = canonical_manifest_bytes(manifest);
    sign_ed25519_hex(signing_key, &payload)
}

/// Validates manifest structure (`sha256` format + non-empty `id`/`version`) and
/// strictly verifies `manifest.ed25519_sig` against `pubkey_hex`.
pub fn verify_manifest_signature(pubkey_hex: &str, manifest: &ModuleManifest) -> Result<()> {
    if manifest.id.trim().is_empty() {
        bail!("module manifest id must not be empty");
    }
    if manifest.version.trim().is_empty() {
        bail!("module manifest version must not be empty");
    }
    if manifest.sha256.len() != 64 || !manifest.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("module manifest sha256 must be 64 hex characters");
    }
    let payload = canonical_manifest_bytes(manifest);
    verify_ed25519_hex(pubkey_hex, &payload, &manifest.ed25519_sig).with_context(|| {
        format!(
            "invalid Ed25519 signature on module manifest '{}'",
            manifest.id
        )
    })
}

// ---------------------------------------------------------------------------
// Associated Request / Decision DTOs for Bagua Traits
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthScheme {
    AmpJwt,
    OAuth21,
    StaticBearer,
    AdminSession,
    ProbeHmac,
    Anonymous,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AuthRequest {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub required_scheme: Option<String>,
    pub resource_uri: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AuthPrincipal {
    pub subject: String,
    pub scheme: AuthScheme,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub audience: Option<String>,
    pub client_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthError {
    #[error("missing credentials")]
    MissingCredentials { www_authenticate: Option<String> },
    #[error("invalid token: {reason}")]
    InvalidToken {
        reason: String,
        www_authenticate: Option<String>,
    },
    #[error("forbidden: {reason}")]
    Forbidden { reason: String },
    #[error("authentication service unavailable: {reason}")]
    ServiceUnavailable { reason: String },
}

impl AuthError {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::MissingCredentials { .. } | Self::InvalidToken { .. } => 401,
            Self::Forbidden { .. } => 403,
            Self::ServiceUnavailable { .. } => 503,
        }
    }

    pub fn www_authenticate(&self) -> Option<&str> {
        match self {
            Self::MissingCredentials { www_authenticate }
            | Self::InvalidToken {
                www_authenticate, ..
            } => www_authenticate.as_deref(),
            Self::Forbidden { .. } | Self::ServiceUnavailable { .. } => None,
        }
    }
}

/// Framework-agnostic HTTP response emitted by OAuth 2.1 / `.well-known` handlers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct OAuthHttpResponse {
    pub status: u16,
    pub content_type: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum McpInspectDecision {
    Allow {
        forwarded_body: Option<serde_json::Value>,
        #[serde(default)]
        stripped_headers: Vec<String>,
        #[serde(default)]
        injected_headers: BTreeMap<String, String>,
        tool_name: Option<String>,
    },
    Block {
        err_class: ErrorClass,
        http_status: u16,
        jsonrpc_error: serde_json::Value,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct McpResponseRewrite {
    pub body: serde_json::Value,
    pub truncated: bool,
    pub original_tools_count: Option<usize>,
    pub filtered_tools_count: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ModelRouteRequest {
    pub alias: String,
    pub effort: Option<String>,
    pub principal: String,
    pub estimated_cost_usd: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ModelRouteDecision {
    Allow {
        upstream_id: String,
        upstream_url: String,
        upstream_model: String,
        context_window: u32,
        max_output_tokens: Option<u32>,
        auth_header: Option<(String, String)>,
    },
    Deny {
        err_class: ErrorClass,
        http_status: u16,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ControlMcpCall {
    pub jsonrpc_id: Option<serde_json::Value>,
    pub method: String,
    pub tool_name: Option<String>,
    #[serde(default)]
    pub arguments: serde_json::Value,
    pub principal: AuthPrincipal,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ControlMcpResult {
    pub ok: bool,
    pub payload: serde_json::Value,
    pub err_class: ErrorClass,
    pub mutated_config: Option<CardoConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PlanReceipt {
    pub plan_id: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub diff: ConfigDiff,
    pub proposed_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ApplyReceipt {
    pub plan_id: String,
    pub applied_at: DateTime<Utc>,
    pub backup_path: Option<String>,
    pub old_sha256: String,
    pub new_sha256: String,
    pub rolled_back_on_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RollbackReceipt {
    pub rolled_back_at: DateTime<Utc>,
    pub restored_from: String,
    pub restored_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RuntimeContext {
    pub config: CardoConfig,
    pub active_streams: usize,
    pub dropped_events: u64,
    pub hub_snapshot: Option<HubSnapshot>,
    pub network_snapshot: Option<NetworkSnapshot>,
    pub ai_connect_snapshot: Option<AiConnectSnapshot>,
    #[serde(default)]
    pub recent_logs: Vec<LogEntry>,
    #[serde(default)]
    pub recent_pulses: Vec<StreamEvent>,
    #[serde(default)]
    pub modules: Vec<ModuleStatusView>,
}

// ---------------------------------------------------------------------------
// 8 Orthogonal Bagua Slot Traits
// ---------------------------------------------------------------------------

/// 乾 (Identity) — Unified authentication pipeline & OAuth 2.1 endpoints.
#[async_trait]
pub trait IdentitySlot: Send + Sync {
    fn manifest(&self) -> &ModuleManifest;
    fn health(&self) -> SlotHealth;

    async fn authenticate(
        &self,
        req: &AuthRequest,
    ) -> std::result::Result<AuthPrincipal, AuthError>;

    /// Handles OAuth 2.1 / `.well-known/*` / DCR / authorize / token endpoints.
    /// Returns `Ok(None)` when `path` is not an OAuth endpoint.
    async fn handle_oauth_endpoint(
        &self,
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Result<Option<OAuthHttpResponse>>;
}

/// 坤 (VaultRef) — Secret reference resolution (`env:` / `file:` 0600) & redaction.
pub trait VaultRefSlot: Send + Sync {
    fn manifest(&self) -> &ModuleManifest;
    fn health(&self) -> SlotHealth;

    fn resolve_secret(&self, secret_ref: &SecretRef) -> Result<String>;
    fn resolve_named(&self, name: &str) -> Result<Option<String>>;
    fn redact_text(&self, input: &str) -> String;
    fn redact_json(&self, value: &mut serde_json::Value);
}

/// 震 (Ingress) — Declarative public/dual-track ingress routing & Cloudflare reconciliation.
#[async_trait]
pub trait IngressSlot: Send + Sync {
    fn manifest(&self) -> &ModuleManifest;
    fn health(&self) -> SlotHealth;

    fn list_routes(&self) -> Vec<IngressRouteView>;
    fn resolve_route(&self, host: Option<&str>, path: &str) -> Option<IngressRouteView>;
    async fn reconcile_status(&self) -> Result<Vec<IngressRouteView>>;
}

/// 巽 (Mesh) — Local host telemetry, Tailscale serve exposure truth, and edge probe aggregation.
#[async_trait]
pub trait MeshSlot: Send + Sync {
    fn manifest(&self) -> &ModuleManifest;
    fn health(&self) -> SlotHealth;

    async fn collect_local_node(&self) -> Result<NodeStatus>;
    async fn collect_tailscale_exposures(
        &self,
    ) -> Result<(bool, Option<String>, Vec<TailscaleExposure>)>;
    fn ingest_probe_heartbeat(&self, heartbeat: ProbeHeartbeat) -> Result<()>;
    async fn network_snapshot(
        &self,
        ingress_routes: Vec<IngressRouteView>,
    ) -> Result<NetworkSnapshot>;
}

/// 坎 (AiPipe) — Virtual MCP tool pruning, bad-header sanitization, bounded outputs, model contracts.
pub trait AiPipeSlot: Send + Sync {
    fn manifest(&self) -> &ModuleManifest;
    fn health(&self) -> SlotHealth;

    fn match_profile(&self, path: &str) -> Option<McpProfileConfig>;
    fn inspect_mcp_request(
        &self,
        profile_id: &str,
        headers: &BTreeMap<String, String>,
        body: Option<&serde_json::Value>,
    ) -> McpInspectDecision;
    fn rewrite_mcp_response(&self, profile_id: &str, body: serde_json::Value)
    -> McpResponseRewrite;
    fn truncate_text_response(&self, profile_id: &str, raw: &str) -> (String, bool);
    fn route_model(&self, req: &ModelRouteRequest) -> ModelRouteDecision;
    fn ai_connect_snapshot(
        &self,
        recent_plans: Vec<ControlPlanSummary>,
        can_rollback: bool,
    ) -> AiConnectSnapshot;
}

/// 离 (Portal) — Unified personal service directory & optimal-access hub snapshot.
#[async_trait]
pub trait PortalSlot: Send + Sync {
    fn manifest(&self) -> &ModuleManifest;
    fn health(&self) -> SlotHealth;

    fn resolve_groups(&self, tailnet_available: bool) -> Vec<PortalGroupView>;
    async fn build_hub_snapshot(
        &self,
        active_streams: usize,
        dropped_events: u64,
        alerts: Vec<AlertBannerItem>,
        modules: Vec<ModuleStatusView>,
        update: UpdateStatusView,
        tailnet_available: bool,
    ) -> Result<HubSnapshot>;
}

/// 艮 (Ledger) — Unified redacted log pipeline, probe log ingestion, gateway pulses & diagnostics.
#[async_trait]
pub trait LedgerSlot: Send + Sync {
    fn manifest(&self) -> &ModuleManifest;
    fn health(&self) -> SlotHealth;

    fn record_pulse(&self, event: StreamEvent) -> Result<()>;
    fn ingest_probe_logs(&self, batch: ProbeLogBatch) -> Result<usize>;
    async fn query_logs(&self, query: &LogQuery) -> Result<LogsResponse>;
    async fn export_diagnostics(&self, ctx: &RuntimeContext) -> Result<DiagnosticBundle>;
}

/// 兑 (ControlMcp) — `/cardo/mcp` 3-tier AI ops guardrails (L1 read, L2 plan, L3 apply/rollback).
#[async_trait]
pub trait ControlMcpSlot: Send + Sync {
    fn manifest(&self) -> &ModuleManifest;
    fn health(&self) -> SlotHealth;

    async fn handle_call(
        &self,
        call: &ControlMcpCall,
        ctx: &RuntimeContext,
    ) -> Result<ControlMcpResult>;
    async fn plan_config(&self, current: &CardoConfig, proposed_yaml: &str) -> Result<PlanReceipt>;
    async fn apply_plan(
        &self,
        plan_id: &str,
        current: &CardoConfig,
    ) -> Result<(ApplyReceipt, CardoConfig)>;
    async fn rollback(&self) -> Result<(RollbackReceipt, CardoConfig)>;
    fn recent_plans(&self) -> Vec<ControlPlanSummary>;
    fn can_rollback(&self) -> bool;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sha256_hex;

    #[test]
    fn bagua_slots_are_eight_and_dual_involutive() {
        assert_eq!(SlotKind::all().len(), 8);
        for slot in SlotKind::all() {
            assert_eq!(slot.dual().dual(), slot);
            assert_ne!(slot.dual(), slot);
        }
    }

    #[test]
    fn capability_guard_is_default_deny_all() {
        let guard = CapabilityGuard::deny_all("third-party-mod", SlotKind::Portal);
        assert!(guard.check_capability(Capability::ReadConfig).is_err());
        assert!(guard.check_capability(Capability::ApplyConfig).is_err());

        let manifest = ModuleManifest {
            id: "builtin-portal".into(),
            version: "0.1.0".into(),
            slot: SlotKind::Portal,
            sha256: sha256_hex(b"builtin-portal"),
            ed25519_sig: String::new(),
            capabilities: vec![Capability::ReadConfig, Capability::NetworkProbe],
            description: "portal".into(),
            builtin: true,
        };
        let allowed = CapabilityGuard::from_manifest(&manifest);
        assert!(allowed.check_capability(Capability::ReadConfig).is_ok());
        assert!(allowed.check_capability(Capability::NetworkProbe).is_ok());
        assert!(allowed.check_capability(Capability::ApplyConfig).is_err());
    }
}
