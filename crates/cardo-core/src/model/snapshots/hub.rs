use crate::model::{HealthStatus, PortalAccessBadge, Severity};
use crate::module::{Capability, SlotHealth, SlotKind, SlotLifecycleState};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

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
