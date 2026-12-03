//! Three Core Primitives (`Endpoint`, `Policy`, `StreamEvent`) and stable wire DTOs
//! shared across `cardo-modules`, `cardo-kernel`, `cardo-probe`, and `web/`.
//!
//! Every enum and struct serializes with `snake_case` field/variant names to keep
//! Rust and TypeScript wire contracts 100% locked.

use crate::module::{Capability, SlotHealth, SlotKind, SlotLifecycleState};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Core Classification Enums
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Ok,
    Warn,
    Critical,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plane {
    /// Data / traffic forwarding plane (lock-free, never blocked by Yin).
    #[default]
    Yang,
    /// Control / ops / observability plane (SQLite, probes, logs, updater).
    Yin,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointKind {
    CloudflareIngress,
    TailscaleServe,
    #[default]
    LocalService,
    RemoteNode,
    PortalSite,
    McpUpstream,
    ModelUpstream,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    #[default]
    Http,
    Https,
    Sse,
    StreamableHttp,
    Tcp,
    UnixSocket,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Healthy,
    Degraded,
    Unhealthy,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    SystemdLog,
    FileLog,
    ProbeLog,
    #[default]
    GatewayPulse,
    AuditEvent,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    #[default]
    None,
    AuthDenied,
    PolicyBlocked,
    BadHeader,
    UpstreamTimeout,
    UpstreamError,
    RateLimited,
    BudgetExceeded,
    Truncated,
    ConfigInvalid,
    Internal,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureKind {
    CloudflarePublic,
    TailscaleFunnel,
    TailnetOnly,
    #[default]
    Loopback,
    Lan,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeSource {
    #[default]
    Local,
    Probe,
    Tailscale,
    Inventory,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortalAccessBadge {
    #[default]
    LocalLoopback,
    TailnetDirect,
    CloudflarePublic,
    Offline,
}

// ---------------------------------------------------------------------------
// Three Core Primitives: Endpoint, Policy, StreamEvent
// ---------------------------------------------------------------------------

/// Primitive 1: Uniform coordinate for any ingress, service, node, portal site,
/// MCP upstream, or model upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Endpoint {
    pub id: String,
    pub kind: EndpointKind,
    pub plane: Plane,
    pub address: String,
    pub transport: TransportKind,
    pub tls: bool,
    pub auth_ref: Option<String>,
    pub health: HealthStatus,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// Primitive 2: Declarative, diffable, machine-enforced contract for MCP tool
/// pruning, header sanitization, output bounds, model routing, and redaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Policy {
    pub id: String,
    pub scope: String,
    #[serde(default)]
    pub allow_tools: Vec<String>,
    #[serde(default)]
    pub deny_tools: Vec<String>,
    #[serde(default)]
    pub strip_headers: Vec<String>,
    #[serde(default)]
    pub inject_headers: BTreeMap<String, String>,
    pub max_response_bytes: Option<usize>,
    pub rate_limit_rpm: Option<u32>,
    #[serde(default)]
    pub model_aliases: BTreeMap<String, String>,
    #[serde(default)]
    pub redact_rules: Vec<String>,
    #[serde(default)]
    pub read_only: bool,
}

/// Primitive 3: Unified redacted stream event spanning local logs, remote probe
/// logs, Yang gateway pulses, and audit records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct StreamEvent {
    pub ts: DateTime<Utc>,
    pub req_id: String,
    pub source: String,
    pub endpoint_id: Option<String>,
    pub kind: StreamKind,
    pub severity: Severity,
    pub status: Option<u16>,
    pub err_class: ErrorClass,
    pub ttft_ms: Option<u64>,
    pub total_ms: Option<u64>,
    pub bytes: Option<u64>,
    pub redacted_summary: String,
}

// ---------------------------------------------------------------------------
// API Envelope
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ApiError {
    pub code: String,
    pub err_class: ErrorClass,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ApiEnvelope<T> {
    pub ok: bool,
    pub ts: DateTime<Utc>,
    pub data: Option<T>,
    pub error: Option<ApiError>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl<T> ApiEnvelope<T> {
    pub fn ok(data: T) -> Self {
        Self {
            ok: true,
            ts: Utc::now(),
            data: Some(data),
            error: None,
            warnings: Vec::new(),
        }
    }

    pub fn ok_with_warnings(data: T, warnings: Vec<String>) -> Self {
        Self {
            ok: true,
            ts: Utc::now(),
            data: Some(data),
            error: None,
            warnings,
        }
    }

    pub fn err(code: impl Into<String>, err_class: ErrorClass, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            ts: Utc::now(),
            data: None,
            error: Some(ApiError {
                code: code.into(),
                err_class,
                message: message.into(),
            }),
            warnings: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Page 1: Hub Snapshot DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AlertBannerItem {
    pub id: String,
    pub severity: Severity,
    pub source: String,
    pub title: String,
    pub detail: String,
    pub ts: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PortalServiceView {
    pub id: String,
    pub name: String,
    pub group: String,
    pub url: String,
    pub fallback_url: Option<String>,
    pub access_badge: PortalAccessBadge,
    pub health: HealthStatus,
    pub latency_ms: Option<u64>,
    pub issue_badge: Option<String>,
    pub endpoint_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PortalGroupView {
    pub id: String,
    pub title: String,
    pub services: Vec<PortalServiceView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct HubSnapshot {
    pub version: String,
    pub generated_at: DateTime<Utc>,
    pub overall: Severity,
    pub active_streams: usize,
    pub dropped_events: u64,
    #[serde(default)]
    pub alerts: Vec<AlertBannerItem>,
    #[serde(default)]
    pub groups: Vec<PortalGroupView>,
    #[serde(default)]
    pub modules: Vec<ModuleStatusView>,
    pub update: UpdateStatusView,
}

// ---------------------------------------------------------------------------
// Page 2: Network & Mesh Snapshot DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DiskUsageView {
    pub mount: String,
    pub filesystem: String,
    pub total_gib: f64,
    pub used_gib: f64,
    pub avail_gib: f64,
    pub used_pct: u8,
    pub severity: Severity,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ServiceUnitStatus {
    pub name: String,
    pub scope: String,
    pub active: bool,
    pub state: String,
    pub memory_mib: Option<f64>,
    pub latency_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct NodeStatus {
    pub id: String,
    pub display_name: String,
    pub role: String,
    pub source: NodeSource,
    pub reachable: bool,
    pub tailscale_ip: Option<String>,
    pub tailscale_relay: Option<String>,
    pub rtt_ms: Option<f64>,
    pub cpu_cores: Option<usize>,
    pub cpu_user_pct: Option<f64>,
    pub cpu_system_pct: Option<f64>,
    pub cpu_steal_pct: Option<f64>,
    pub load_1m: Option<f64>,
    pub mem_used_mib: Option<u64>,
    pub mem_total_mib: Option<u64>,
    pub uptime_secs: Option<u64>,
    #[serde(default)]
    pub disks: Vec<DiskUsageView>,
    #[serde(default)]
    pub services: Vec<ServiceUnitStatus>,
    pub rss_kib: Option<u64>,
    pub last_seen: DateTime<Utc>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IngressRouteView {
    pub id: String,
    pub public_host: String,
    pub path_prefix: String,
    pub exposure: ExposureKind,
    pub auth_mode: String,
    pub target: String,
    pub health: HealthStatus,
    pub latency_ms: Option<u64>,
    pub track: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct TailscaleExposure {
    pub port: u16,
    pub exposure: ExposureKind,
    pub protocol: String,
    pub target: String,
    pub dns_name: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct NetworkSnapshot {
    pub generated_at: DateTime<Utc>,
    pub tailscale_online: bool,
    pub tailscale_self_ip: Option<String>,
    #[serde(default)]
    pub nodes: Vec<NodeStatus>,
    #[serde(default)]
    pub ingress_routes: Vec<IngressRouteView>,
    #[serde(default)]
    pub tailscale_exposures: Vec<TailscaleExposure>,
}

// ---------------------------------------------------------------------------
// Page 3: AI Connect Snapshot DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AiPipeProfileView {
    pub id: String,
    pub path: String,
    pub upstream_id: String,
    pub auth_scheme: String,
    pub read_only: bool,
    pub upstream_tool_count: Option<usize>,
    pub exposed_tool_count: usize,
    #[serde(default)]
    pub allow_tools: Vec<String>,
    #[serde(default)]
    pub deny_tools: Vec<String>,
    #[serde(default)]
    pub strip_headers: Vec<String>,
    #[serde(default)]
    pub inject_headers: BTreeMap<String, String>,
    pub max_response_bytes: Option<usize>,
    pub health: HealthStatus,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ModelContractView {
    pub alias: String,
    pub upstream_id: String,
    pub upstream_model: String,
    pub context_window: u32,
    pub max_output_tokens: Option<u32>,
    #[serde(default)]
    pub allowed_efforts: Vec<String>,
    #[serde(default)]
    pub denied_efforts: Vec<String>,
    pub rpm_limit: Option<u32>,
    pub daily_budget_usd: Option<f64>,
    pub enabled: bool,
    pub phase_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ControlPlanSummary {
    pub plan_id: String,
    pub created_at: DateTime<Utc>,
    pub status: String,
    pub summary: String,
    pub added_count: usize,
    pub removed_count: usize,
    pub changed_count: usize,
    pub config_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ClientSnippetBundle {
    pub client: String,
    pub label: String,
    pub transport: String,
    pub endpoint_url: String,
    pub snippet: String,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AiConnectSnapshot {
    pub generated_at: DateTime<Utc>,
    #[serde(default)]
    pub mcp_profiles: Vec<AiPipeProfileView>,
    #[serde(default)]
    pub model_contracts: Vec<ModelContractView>,
    #[serde(default)]
    pub client_snippets: Vec<ClientSnippetBundle>,
    #[serde(default)]
    pub recent_plans: Vec<ControlPlanSummary>,
    pub control_mcp_path: String,
    pub can_rollback: bool,
}

// ---------------------------------------------------------------------------
// Page 4: Unified Logs & Diagnostics DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LogEntry {
    pub id: Option<i64>,
    pub ts: DateTime<Utc>,
    pub req_id: Option<String>,
    pub source: String,
    pub node_id: Option<String>,
    pub service: Option<String>,
    pub kind: StreamKind,
    pub severity: Severity,
    pub status: Option<u16>,
    pub err_class: ErrorClass,
    pub ttft_ms: Option<u64>,
    pub total_ms: Option<u64>,
    pub bytes: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LogQuery {
    pub source: Option<String>,
    pub node_id: Option<String>,
    pub service: Option<String>,
    pub kind: Option<StreamKind>,
    #[serde(default)]
    pub only_errors: bool,
    pub keyword: Option<String>,
    pub since: Option<DateTime<Utc>>,
    #[serde(default = "default_log_query_limit")]
    pub limit: usize,
}

fn default_log_query_limit() -> usize {
    200
}

impl Default for LogQuery {
    fn default() -> Self {
        Self {
            source: None,
            node_id: None,
            service: None,
            kind: None,
            only_errors: false,
            keyword: None,
            since: None,
            limit: default_log_query_limit(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LogsResponse {
    pub generated_at: DateTime<Utc>,
    pub total_matched: usize,
    pub truncated: bool,
    #[serde(default)]
    pub available_sources: Vec<String>,
    #[serde(default)]
    pub entries: Vec<LogEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DiagnosticBundle {
    pub generated_at: DateTime<Utc>,
    pub cardo_version: String,
    pub overall: Severity,
    pub active_streams: usize,
    pub dropped_events: u64,
    pub config_sha256: String,
    #[serde(default)]
    pub alerts: Vec<AlertBannerItem>,
    #[serde(default)]
    pub nodes: Vec<NodeStatus>,
    #[serde(default)]
    pub modules: Vec<ModuleStatusView>,
    #[serde(default)]
    pub recent_errors: Vec<LogEntry>,
    #[serde(default)]
    pub recent_pulses: Vec<StreamEvent>,
}

// ---------------------------------------------------------------------------
// Modules, Updater, and Edge Probe Wire DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ModuleStatusView {
    pub slot: SlotKind,
    pub module_id: String,
    pub version: String,
    pub builtin: bool,
    pub state: SlotLifecycleState,
    pub health: SlotHealth,
    pub inflight: usize,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    pub last_switched_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct UpdateStatusView {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub state: String,
    pub idle_gate_allowed: bool,
    #[serde(default)]
    pub defer_reasons: Vec<String>,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub backup_available: bool,
}

impl Default for UpdateStatusView {
    fn default() -> Self {
        Self {
            current_version: crate::CARDO_VERSION.to_string(),
            latest_version: None,
            update_available: false,
            state: "idle".to_string(),
            idle_gate_allowed: false,
            defer_reasons: Vec::new(),
            last_checked_at: None,
            backup_available: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProbeHeartbeat {
    pub node_id: String,
    pub hostname: String,
    pub role: String,
    pub tailscale_ip: Option<String>,
    pub cpu_cores: usize,
    pub cpu_user_pct: f64,
    pub cpu_system_pct: f64,
    pub cpu_steal_pct: f64,
    pub mem_used_mib: u64,
    pub mem_total_mib: u64,
    pub mem_avail_mib: u64,
    pub load_1m: f64,
    pub uptime_secs: u64,
    pub rss_kib: Option<u64>,
    #[serde(default)]
    pub disks: Vec<DiskUsageView>,
    #[serde(default)]
    pub services: Vec<ServiceUnitStatus>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProbeLogRecord {
    pub ts: DateTime<Utc>,
    pub service: String,
    pub severity: Severity,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProbeLogBatch {
    pub node_id: String,
    pub sent_at: DateTime<Utc>,
    #[serde(default)]
    pub records: Vec<ProbeLogRecord>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_dto_serialization_uses_snake_case() {
        let env = ApiEnvelope::<String>::err(
            "policy_blocked",
            ErrorClass::PolicyBlocked,
            "write tool blocked",
        );
        let json = serde_json::to_value(&env).unwrap();
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"]["err_class"], "policy_blocked");

        let ev = StreamEvent {
            ts: Utc::now(),
            req_id: "req-1".into(),
            source: "ai_pipe".into(),
            endpoint_id: Some("nmem-local".into()),
            kind: StreamKind::GatewayPulse,
            severity: Severity::Ok,
            status: Some(200),
            err_class: ErrorClass::None,
            ttft_ms: Some(12),
            total_ms: Some(34),
            bytes: Some(512),
            redacted_summary: "POST /mcp/nmem/ro -> 200".into(),
        };
        let ev_json = serde_json::to_value(&ev).unwrap();
        assert_eq!(ev_json["kind"], "gateway_pulse");
        assert_eq!(ev_json["err_class"], "none");
        assert_eq!(ev_json["severity"], "ok");
    }
}
