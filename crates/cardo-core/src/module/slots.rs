//! Frozen Bagua 8 slot traits and request/decision/receipt contracts.

use super::{ModuleManifest, SlotHealth};
use crate::config::{AuthSchemeRequirement, CardoConfig, ConfigDiff, McpProfileConfig, SecretRef};
use crate::model::{
    AiConnectSnapshot, AlertBannerItem, ControlPlanSummary, DiagnosticBundle, ErrorClass,
    HubSnapshot, IngressRouteView, LogEntry, LogQuery, LogsResponse, ModuleStatusView,
    NetworkSnapshot, NodeStatus, PortalGroupView, ProbeHeartbeat, ProbeLogBatch, StreamEvent,
    TailscaleExposure, UpdateStatusView,
};
use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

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
    pub required_scheme: Option<AuthSchemeRequirement>,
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
    /// Ingests a persisted heartbeat preserving its original `received_at` timestamp
    /// so stale nodes never resurrect as reachable after restart or hot-reload.
    fn ingest_probe_heartbeat_at(
        &self,
        heartbeat: ProbeHeartbeat,
        _received_at: DateTime<Utc>,
    ) -> Result<()> {
        self.ingest_probe_heartbeat(heartbeat)
    }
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
    /// Finalizes a validated plan after the kernel's 8-slot self-check and atomic swap
    /// complete (`applied = true`) or fail (`applied = false`).
    fn finalize_plan(&self, _plan_id: &str, _applied: bool) -> Result<()> {
        Ok(())
    }
    fn recent_plans(&self) -> Vec<ControlPlanSummary>;
    fn can_rollback(&self) -> bool;
}
