use super::hub::{AlertBannerItem, ModuleStatusView};
use super::network::NodeStatus;
use crate::model::{ErrorClass, Severity, StreamEvent, StreamKind};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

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

pub fn log_entry_is_error(entry: &LogEntry) -> bool {
    matches!(entry.severity, Severity::Warn | Severity::Critical)
        || entry.err_class != ErrorClass::None
        || entry.status.is_some_and(|s| s >= 400)
}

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
