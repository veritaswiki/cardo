use super::super::{
    KernelStore, MAX_STORE_QUERY_LIMIT, clamp_store_limit, escape_like_pattern, format_utc_ts,
    parse_utc_ts,
};
use anyhow::Result;
use cardo_core::model::{
    ErrorClass, LogEntry, LogQuery, LogsResponse, Severity, StreamEvent, StreamKind,
};
use chrono::Utc;
use rusqlite::{Connection, Row, params, types::Value};
use std::collections::BTreeSet;

struct LogQueryFilters<'a> {
    ws_filter: Option<&'a str>,
    from_sql: &'static str,
    where_sql: String,
    binds: Vec<Value>,
}

fn build_log_query_filters(query: &LogQuery) -> LogQueryFilters<'_> {
    let mut clauses: Vec<String> = Vec::new();
    let mut binds: Vec<Value> = Vec::new();

    let ws_filter = query
        .workspace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(ws) = ws_filter {
        binds.push(Value::Text(ws.to_string()));
        clauses.push(format!("workspace_id = ?{}", binds.len()));
    }
    if let Some(ref source) = query.source
        && !source.trim().is_empty()
    {
        let trimmed = source.trim();
        let exact_idx = binds.len() + 1;
        binds.push(Value::Text(trimmed.to_string()));
        let low_idx = binds.len() + 1;
        binds.push(Value::Text(format!("{trimmed}:")));
        let high_idx = binds.len() + 1;
        binds.push(Value::Text(format!("{trimmed};")));
        clauses.push(format!(
            "(source COLLATE NOCASE = ?{exact_idx} OR (source COLLATE NOCASE >= ?{low_idx} AND source COLLATE NOCASE < ?{high_idx}))"
        ));
    }
    if let Some(ref node_id) = query.node_id
        && !node_id.trim().is_empty()
    {
        binds.push(Value::Text(node_id.trim().to_string()));
        clauses.push(format!("node_id = ?{}", binds.len()));
    }
    if let Some(ref service) = query.service
        && !service.trim().is_empty()
    {
        binds.push(Value::Text(service.trim().to_string()));
        clauses.push(format!("service = ?{}", binds.len()));
    }
    if let Some(kind) = query.kind {
        binds.push(Value::Text(kind.as_str().to_string()));
        clauses.push(format!("kind = ?{}", binds.len()));
    }
    if query.only_errors {
        clauses.push("is_error = 1".to_string());
    }
    if let Some(ref kw) = query.keyword
        && !kw.trim().is_empty()
    {
        let needle = format!("%{}%", escape_like_pattern(&kw.trim().to_ascii_lowercase()));
        binds.push(Value::Text(needle));
        clauses.push(format!(
            "(LOWER(message) LIKE ?{idx} ESCAPE '\\' OR LOWER(source) LIKE ?{idx} ESCAPE '\\' OR LOWER(COALESCE(service, '')) LIKE ?{idx} ESCAPE '\\' OR LOWER(COALESCE(req_id, '')) LIKE ?{idx} ESCAPE '\\' OR LOWER(err_class) LIKE ?{idx} ESCAPE '\\')",
            idx = binds.len()
        ));
    }
    if let Some(since) = query.since {
        binds.push(Value::Text(format_utc_ts(since)));
        clauses.push(format!("ts >= ?{}", binds.len()));
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };

    let from_sql = if query.only_errors && ws_filter.is_none() {
        "FROM stream_logs INDEXED BY idx_stream_logs_err_ts"
    } else if query.only_errors && ws_filter.is_some() {
        "FROM stream_logs INDEXED BY idx_stream_logs_ws_err_ts"
    } else {
        "FROM stream_logs"
    };

    LogQueryFilters {
        ws_filter,
        from_sql,
        where_sql,
        binds,
    }
}

fn map_log_entry_row(r: &Row<'_>) -> rusqlite::Result<LogEntry> {
    let id: i64 = r.get(0)?;
    let ts_raw: String = r.get(1)?;
    let kind_raw: String = r.get(6)?;
    let sev_raw: String = r.get(7)?;
    let status: Option<i64> = r.get(8)?;
    let err_raw: String = r.get(9)?;
    let ttft: Option<i64> = r.get(10)?;
    let total: Option<i64> = r.get(11)?;
    let bytes: Option<i64> = r.get(12)?;
    let ws_col: String = r.get(14)?;
    Ok(LogEntry {
        id: Some(id),
        ts: parse_utc_ts(&ts_raw),
        req_id: r.get(2)?,
        source: r.get(3)?,
        node_id: r.get(4)?,
        service: r.get(5)?,
        kind: kind_raw.parse().unwrap_or(StreamKind::GatewayPulse),
        severity: sev_raw.parse().unwrap_or(Severity::Unknown),
        status: status.and_then(|v| u16::try_from(v).ok()),
        err_class: err_raw.parse().unwrap_or(ErrorClass::None),
        ttft_ms: ttft.and_then(|v| u64::try_from(v).ok()),
        total_ms: total.and_then(|v| u64::try_from(v).ok()),
        bytes: bytes.and_then(|v| u64::try_from(v).ok()),
        message: r.get(13)?,
        workspace_id: Some(ws_col),
    })
}

fn map_stream_event_row(r: &Row<'_>) -> rusqlite::Result<StreamEvent> {
    let ts_raw: String = r.get(0)?;
    let req_id: Option<String> = r.get(1)?;
    let kind_raw: String = r.get(4)?;
    let sev_raw: String = r.get(5)?;
    let status: Option<i64> = r.get(6)?;
    let err_raw: String = r.get(7)?;
    let ttft: Option<i64> = r.get(8)?;
    let total: Option<i64> = r.get(9)?;
    let bytes: Option<i64> = r.get(10)?;
    Ok(StreamEvent {
        ts: parse_utc_ts(&ts_raw),
        req_id: req_id.unwrap_or_default(),
        source: r.get(2)?,
        endpoint_id: r.get(3)?,
        kind: kind_raw.parse().unwrap_or(StreamKind::GatewayPulse),
        severity: sev_raw.parse().unwrap_or(Severity::Unknown),
        status: status.and_then(|v| u16::try_from(v).ok()),
        err_class: err_raw.parse().unwrap_or(ErrorClass::None),
        ttft_ms: ttft.and_then(|v| u64::try_from(v).ok()),
        total_ms: total.and_then(|v| u64::try_from(v).ok()),
        bytes: bytes.and_then(|v| u64::try_from(v).ok()),
        redacted_summary: r.get(11)?,
    })
}

fn query_available_sources(conn: &Connection, ws_filter: Option<&str>) -> Result<Vec<String>> {
    let sources = if let Some(ws) = ws_filter {
        let mut src_stmt = conn.prepare_cached(
            "SELECT DISTINCT source FROM stream_logs
             WHERE workspace_id = ?1
             ORDER BY source ASC",
        )?;
        src_stmt
            .query_map(params![ws], |r| r.get::<_, String>(0))?
            .filter_map(std::result::Result::ok)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    } else {
        let mut src_stmt = conn.prepare_cached(
            "WITH RECURSIVE distinct_sources(s) AS (
                 SELECT MIN(source) FROM stream_logs
                 UNION ALL
                 SELECT (SELECT MIN(source) FROM stream_logs WHERE source > s)
                 FROM distinct_sources
                 WHERE s IS NOT NULL
             )
             SELECT s FROM distinct_sources WHERE s IS NOT NULL ORDER BY s ASC",
        )?;
        src_stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .filter_map(std::result::Result::ok)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    Ok(sources)
}

impl KernelStore {
    pub fn query_logs(&self, query: &LogQuery, max_limit: usize) -> Result<LogsResponse> {
        let conn = self.lock_read_conn();
        let filters = build_log_query_filters(query);

        let count_sql = format!("SELECT COUNT(*) {} {}", filters.from_sql, filters.where_sql);
        let total_matched: i64 = {
            let mut count_stmt = conn.prepare_cached(&count_sql)?;
            count_stmt.query_row(rusqlite::params_from_iter(filters.binds.iter()), |row| {
                row.get(0)
            })?
        };
        let total_matched = usize::try_from(total_matched).unwrap_or(0);

        let bounded_max = max_limit.clamp(1, MAX_STORE_QUERY_LIMIT);
        let effective_limit = query.limit.clamp(1, bounded_max);
        let mut query_binds = filters.binds;
        query_binds.push(Value::Integer(effective_limit as i64));
        let select_sql = format!(
            "SELECT id, ts, req_id, source, node_id, service, kind, severity, status,
                    err_class, ttft_ms, total_ms, bytes, message, workspace_id
             {}
             {}
             ORDER BY ts DESC, id DESC
             LIMIT ?{}",
            filters.from_sql,
            filters.where_sql,
            query_binds.len()
        );

        let mut stmt = conn.prepare_cached(&select_sql)?;
        let entries = stmt
            .query_map(
                rusqlite::params_from_iter(query_binds.iter()),
                map_log_entry_row,
            )?
            .filter_map(std::result::Result::ok)
            .collect::<Vec<_>>();

        let available_sources = query_available_sources(&conn, filters.ws_filter)?;
        let truncated = total_matched > entries.len();
        Ok(LogsResponse {
            generated_at: Utc::now(),
            total_matched,
            truncated,
            available_sources,
            entries,
        })
    }

    pub fn recent_pulses(&self, limit: usize) -> Result<Vec<StreamEvent>> {
        self.recent_pulses_for_workspace(limit, None)
    }

    pub fn recent_pulses_for_workspace(
        &self,
        limit: usize,
        workspace_id: Option<&str>,
    ) -> Result<Vec<StreamEvent>> {
        let conn = self.lock_read_conn();
        let ws_filter = workspace_id.map(str::trim).filter(|s| !s.is_empty());
        let rows = if let Some(ws) = ws_filter {
            let mut stmt = conn.prepare_cached(
                "SELECT ts, req_id, source, service, kind, severity, status,
                        err_class, ttft_ms, total_ms, bytes, message
                 FROM stream_logs
                 WHERE workspace_id = ?1 AND kind IN ('gateway_pulse', 'audit_event')
                 ORDER BY ts DESC, id DESC
                 LIMIT ?2",
            )?;
            stmt.query_map(params![ws, clamp_store_limit(limit)], map_stream_event_row)?
                .filter_map(std::result::Result::ok)
                .collect()
        } else {
            let mut stmt = conn.prepare_cached(
                "SELECT ts, req_id, source, service, kind, severity, status,
                        err_class, ttft_ms, total_ms, bytes, message
                 FROM stream_logs
                 WHERE kind IN ('gateway_pulse', 'audit_event')
                 ORDER BY ts DESC, id DESC
                 LIMIT ?1",
            )?;
            stmt.query_map(params![clamp_store_limit(limit)], map_stream_event_row)?
                .filter_map(std::result::Result::ok)
                .collect()
        };
        Ok(rows)
    }
}
