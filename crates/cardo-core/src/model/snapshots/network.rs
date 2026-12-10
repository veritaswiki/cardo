use crate::model::{ExposureKind, HealthStatus, NodeSource, Severity};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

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
