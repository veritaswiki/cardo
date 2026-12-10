use super::network::{DiskUsageView, ServiceUnitStatus};
use crate::model::Severity;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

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
