//! Page snapshot DTOs (Hub, Network, AI Connect, Logs), diagnostic bundles,
//! module/update status views, and probe wire payloads.

use super::{
    ErrorClass, ExposureKind, HealthStatus, NodeSource, PortalAccessBadge, Severity, StreamEvent,
    StreamKind,
};
use crate::module::{Capability, SlotHealth, SlotKind, SlotLifecycleState};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
