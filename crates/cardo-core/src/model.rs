//! Three Core Primitives (`Endpoint`, `Policy`, `StreamEvent`) and stable wire DTOs
//! shared across `cardo-modules`, `cardo-kernel`, `cardo-probe`, and `web/`.
//!
//! Every enum and struct serializes with `snake_case` field/variant names to keep
//! Rust and TypeScript wire contracts 100% locked.

use crate::config::{
    AiUpstreamConfig, ExternalOAuthKind, IngressRouteConfig, McpProfileConfig, MeshNodeConfig,
    ModelAliasConfig, PortalGroupConfig, RegistrationMode, normalize_route_path,
};
use crate::module::{Capability, SlotHealth, SlotKind, SlotLifecycleState};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

// ---------------------------------------------------------------------------
// Core Classification Enums
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Ok,
    #[default]
    Unknown,
    Warn,
    Critical,
}

impl Severity {
    /// Numeric severity rank strictly ordered `Ok(0) < Unknown(1) < Warn(2) < Critical(3)`.
    pub const fn rank(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Unknown => 1,
            Self::Warn => 2,
            Self::Critical => 3,
        }
    }

    pub const fn max_severity(a: Self, b: Self) -> Self {
        if b.rank() > a.rank() { b } else { a }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Unknown => "unknown",
            Self::Warn => "warn",
            Self::Critical => "critical",
        }
    }

    /// Infers log line severity uniformly across local file tailers, journald, and edge probes.
    pub fn infer_from_log_line(line: &str) -> Self {
        let upper = line.to_ascii_uppercase();
        if upper.contains("ERROR")
            || upper.contains("FATAL")
            || upper.contains("CRIT")
            || upper.contains("PANIC")
        {
            Self::Critical
        } else if upper.contains("WARN") {
            Self::Warn
        } else {
            Self::Ok
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ok" => Ok(Self::Ok),
            "unknown" => Ok(Self::Unknown),
            "warn" => Ok(Self::Warn),
            "critical" => Ok(Self::Critical),
            other => anyhow::bail!("unknown severity '{other}'"),
        }
    }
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    SystemdLog,
    FileLog,
    ProbeLog,
    #[default]
    GatewayPulse,
    AuditEvent,
}

impl StreamKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemdLog => "systemd_log",
            Self::FileLog => "file_log",
            Self::ProbeLog => "probe_log",
            Self::GatewayPulse => "gateway_pulse",
            Self::AuditEvent => "audit_event",
        }
    }
}

impl fmt::Display for StreamKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for StreamKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "systemd_log" => Ok(Self::SystemdLog),
            "file_log" => Ok(Self::FileLog),
            "probe_log" => Ok(Self::ProbeLog),
            "gateway_pulse" => Ok(Self::GatewayPulse),
            "audit_event" => Ok(Self::AuditEvent),
            other => anyhow::bail!("unknown stream kind '{other}'"),
        }
    }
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

impl ErrorClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AuthDenied => "auth_denied",
            Self::PolicyBlocked => "policy_blocked",
            Self::BadHeader => "bad_header",
            Self::UpstreamTimeout => "upstream_timeout",
            Self::UpstreamError => "upstream_error",
            Self::RateLimited => "rate_limited",
            Self::BudgetExceeded => "budget_exceeded",
            Self::Truncated => "truncated",
            Self::ConfigInvalid => "config_invalid",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for ErrorClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ErrorClass {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "auth_denied" => Ok(Self::AuthDenied),
            "policy_blocked" => Ok(Self::PolicyBlocked),
            "bad_header" => Ok(Self::BadHeader),
            "upstream_timeout" => Ok(Self::UpstreamTimeout),
            "upstream_error" => Ok(Self::UpstreamError),
            "rate_limited" => Ok(Self::RateLimited),
            "budget_exceeded" => Ok(Self::BudgetExceeded),
            "truncated" => Ok(Self::Truncated),
            "config_invalid" => Ok(Self::ConfigInvalid),
            "internal" => Ok(Self::Internal),
            other => anyhow::bail!("unknown error class '{other}'"),
        }
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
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
            workspace_id: None,
        }
    }
}

/// Canonical deduplication key for merged log streams across SQLite and live `LedgerSlot`.
/// Includes `req_id` so distinct same-millisecond requests never collide, and preserves
/// line/row `id` when `req_id` is absent (`FileLog` / `SystemdLog` / `ProbeLog`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LogDedupKey {
    pub ts_ms: i64,
    pub kind: StreamKind,
    pub source: String,
    pub req_id: Option<String>,
    pub row_id: Option<i64>,
    pub service: Option<String>,
    pub message: String,
    pub workspace_id: Option<String>,
}

impl LogEntry {
    pub fn dedup_key(&self) -> LogDedupKey {
        LogDedupKey {
            ts_ms: self.ts.timestamp_millis(),
            kind: self.kind,
            source: self.source.clone(),
            req_id: self.req_id.clone(),
            row_id: self.id.filter(|_| self.req_id.is_none()),
            service: self.service.clone(),
            message: self.message.clone(),
            workspace_id: self.workspace_id.clone(),
        }
    }
}

/// Returns `true` when `entry` represents an error/warning/non-2xx event.
pub fn log_entry_is_error(entry: &LogEntry) -> bool {
    matches!(entry.severity, Severity::Warn | Severity::Critical)
        || entry.err_class != ErrorClass::None
        || entry.status.is_some_and(|s| s >= 400)
}

/// Canonical `LogQuery` predicate shared between in-memory filtering (`DefaultLedger`,
/// `DefaultControlMcp`) and SQLite `KernelStore::query_logs` parity tests.
pub fn matches_log_query(entry: &LogEntry, q: &LogQuery) -> bool {
    if let Some(ref ws_id) = q.workspace_id
        && !ws_id.trim().is_empty()
        && entry.workspace_id.as_deref() != Some(ws_id.trim())
    {
        return false;
    }
    if let Some(ref src) = q.source
        && !src.trim().is_empty()
    {
        let s = src.trim();
        let exact = entry.source.eq_ignore_ascii_case(s);
        let prefix = entry
            .source
            .to_ascii_lowercase()
            .starts_with(&format!("{}:", s.to_ascii_lowercase()));
        if !exact && !prefix {
            return false;
        }
    }
    if let Some(ref node_id) = q.node_id
        && !node_id.trim().is_empty()
        && entry.node_id.as_deref() != Some(node_id.trim())
    {
        return false;
    }
    if let Some(ref service) = q.service
        && !service.trim().is_empty()
        && entry.service.as_deref() != Some(service.trim())
    {
        return false;
    }
    if let Some(kind) = q.kind
        && entry.kind != kind
    {
        return false;
    }
    if q.only_errors && !log_entry_is_error(entry) {
        return false;
    }
    if let Some(since) = q.since
        && entry.ts < since
    {
        return false;
    }
    if let Some(ref kw) = q.keyword
        && !kw.trim().is_empty()
    {
        let needle = kw.trim().to_ascii_lowercase();
        let in_msg = entry.message.to_ascii_lowercase().contains(&needle);
        let in_src = entry.source.to_ascii_lowercase().contains(&needle);
        let in_svc = entry
            .service
            .as_deref()
            .is_some_and(|s| s.to_ascii_lowercase().contains(&needle));
        let in_req = entry
            .req_id
            .as_deref()
            .is_some_and(|s| s.to_ascii_lowercase().contains(&needle));
        let in_err = entry.err_class.as_str().contains(&needle);
        if !in_msg && !in_src && !in_svc && !in_req && !in_err {
            return false;
        }
    }
    true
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct HealthzResponse {
    pub status: String,
    pub version: String,
    pub active_streams: usize,
    pub dropped_events: u64,
    pub rss_kib: Option<u64>,
    pub modules_healthy: bool,
    pub idle_gate_ready: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProbeHeartbeatAck {
    pub accepted: bool,
    pub node_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProbeLogsAck {
    pub ingested: usize,
    pub node_id: String,
}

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

    #[test]
    fn severity_order_rank_inference_and_enum_str_roundtrip() {
        assert!(Severity::Ok < Severity::Unknown);
        assert!(Severity::Unknown < Severity::Warn);
        assert!(Severity::Warn < Severity::Critical);
        assert_eq!(
            Severity::max_severity(Severity::Unknown, Severity::Critical),
            Severity::Critical
        );
        assert_eq!(
            Severity::max_severity(Severity::Warn, Severity::Unknown),
            Severity::Warn
        );
        assert_eq!(
            Severity::infer_from_log_line("ERROR upstream failed"),
            Severity::Critical
        );
        assert_eq!(
            Severity::infer_from_log_line("FATAL panic in worker"),
            Severity::Critical
        );
        assert_eq!(
            Severity::infer_from_log_line("CRIT disk full"),
            Severity::Critical
        );
        assert_eq!(
            Severity::infer_from_log_line("WARN slow response"),
            Severity::Warn
        );
        assert_eq!(
            Severity::infer_from_log_line("INFO started cleanly"),
            Severity::Ok
        );

        for sev in [
            Severity::Ok,
            Severity::Unknown,
            Severity::Warn,
            Severity::Critical,
        ] {
            assert_eq!(serde_json::to_value(sev).unwrap(), sev.as_str());
            assert_eq!(sev.as_str().parse::<Severity>().unwrap(), sev);
        }

        for kind in [
            StreamKind::SystemdLog,
            StreamKind::FileLog,
            StreamKind::ProbeLog,
            StreamKind::GatewayPulse,
            StreamKind::AuditEvent,
        ] {
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_str());
            assert_eq!(kind.as_str().parse::<StreamKind>().unwrap(), kind);
        }

        for ec in [
            ErrorClass::None,
            ErrorClass::AuthDenied,
            ErrorClass::PolicyBlocked,
            ErrorClass::BadHeader,
            ErrorClass::UpstreamTimeout,
            ErrorClass::UpstreamError,
            ErrorClass::RateLimited,
            ErrorClass::BudgetExceeded,
            ErrorClass::Truncated,
            ErrorClass::ConfigInvalid,
            ErrorClass::Internal,
        ] {
            assert_eq!(serde_json::to_value(ec).unwrap(), ec.as_str());
            assert_eq!(ec.as_str().parse::<ErrorClass>().unwrap(), ec);
        }
    }

    #[test]
    fn canonical_matches_log_query_handles_source_prefix_req_id_and_errors() {
        let now = Utc::now();
        let entry = LogEntry {
            id: Some(1),
            ts: now,
            req_id: Some("req-abc-999".to_string()),
            source: "probe:edge-01".to_string(),
            node_id: Some("edge-01".to_string()),
            service: Some("sing-box".to_string()),
            kind: StreamKind::ProbeLog,
            severity: Severity::Warn,
            status: Some(502),
            err_class: ErrorClass::UpstreamError,
            ttft_ms: None,
            total_ms: None,
            bytes: None,
            message: "upstream 100%_retry failed".to_string(),
            workspace_id: Some("ws-team-a".to_string()),
        };

        assert!(log_entry_is_error(&entry));
        assert!(matches_log_query(
            &entry,
            &LogQuery {
                workspace_id: Some("ws-team-a".to_string()),
                ..Default::default()
            }
        ));
        assert!(!matches_log_query(
            &entry,
            &LogQuery {
                workspace_id: Some("ws-team-b".to_string()),
                ..Default::default()
            }
        ));
        assert!(matches_log_query(
            &entry,
            &LogQuery {
                source: Some("PROBE".to_string()),
                ..Default::default()
            }
        ));
        assert!(matches_log_query(
            &entry,
            &LogQuery {
                source: Some("probe:edge-01".to_string()),
                ..Default::default()
            }
        ));
        assert!(!matches_log_query(
            &entry,
            &LogQuery {
                source: Some("prob".to_string()),
                ..Default::default()
            }
        ));
        assert!(matches_log_query(
            &entry,
            &LogQuery {
                keyword: Some("REQ-ABC-999".to_string()),
                ..Default::default()
            }
        ));
        assert!(matches_log_query(
            &entry,
            &LogQuery {
                keyword: Some("100%_retry".to_string()),
                ..Default::default()
            }
        ));
        assert!(!matches_log_query(
            &entry,
            &LogQuery {
                keyword: Some("100Xretry".to_string()),
                ..Default::default()
            }
        ));
    }
}
