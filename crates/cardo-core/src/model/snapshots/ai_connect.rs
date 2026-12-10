use crate::model::HealthStatus;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
