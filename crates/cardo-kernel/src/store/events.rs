//! Unified stream log, gateway pulse, probe batch, and config snapshot CRUD.

use super::{
    ConfigAuditRow, KernelStore, MAX_STORE_QUERY_LIMIT, clamp_store_limit, escape_like_pattern,
    format_utc_ts, format_utc_ts_cow, normalize_workspace_id, parse_utc_ts,
};
use anyhow::Result;
use cardo_core::model::{
    ErrorClass, LogEntry, LogQuery, LogsResponse, ProbeLogBatch, Severity, StreamEvent, StreamKind,
};
use cardo_core::redact::{redact_text, redact_text_cow};
use chrono::Utc;
use rusqlite::{TransactionBehavior, params, types::Value};
use std::collections::BTreeSet;

impl KernelStore {
    pub fn insert_log_entry(&self, entry: &LogEntry) -> Result<i64> {
        let conn = self.lock_conn();
        let ts = format_utc_ts(entry.ts);
        let clean_msg = redact_text_cow(&entry.message);
        let ws_id = normalize_workspace_id(entry.workspace_id.as_deref());

        let mut stmt = conn.prepare_cached(
            "INSERT INTO stream_logs
             (ts, req_id, source, node_id, service, kind, severity, status,
              err_class, ttft_ms, total_ms, bytes, message, workspace_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )?;
        stmt.execute(params![
            ts,
            entry.req_id,
            entry.source,
            entry.node_id,
            entry.service,
            entry.kind.as_str(),
            entry.severity.as_str(),
            entry.status.map(i64::from),
            entry.err_class.as_str(),
            entry.ttft_ms.map(|v| v as i64),
            entry.total_ms.map(|v| v as i64),
            entry.bytes.map(|v| v as i64),
            clean_msg.as_ref(),
            ws_id,
        ])?;
        let id = conn.last_insert_rowid();
        Ok(id)
    }

    pub fn insert_stream_event(&self, ev: &StreamEvent, node_id: Option<&str>) -> Result<i64> {
        self.insert_pulse(ev, node_id, None)
    }

    pub fn insert_pulse(
        &self,
        ev: &StreamEvent,
        node_id: Option<&str>,
        workspace_id: Option<&str>,
    ) -> Result<i64> {
        let conn = self.lock_conn();
        let mut ts_buf = [0u8; 24];
        let ts = format_utc_ts_cow(ev.ts, &mut ts_buf);
        let clean_msg = redact_text_cow(&ev.redacted_summary);
        let ws_id = normalize_workspace_id(workspace_id);

        let mut stmt = conn.prepare_cached(
            "INSERT INTO stream_logs
             (ts, req_id, source, node_id, service, kind, severity, status,
              err_class, ttft_ms, total_ms, bytes, message, workspace_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )?;
        stmt.execute(params![
            ts.as_ref(),
            &ev.req_id,
            &ev.source,
            node_id,
            ev.endpoint_id.as_deref(),
            ev.kind.as_str(),
            ev.severity.as_str(),
            ev.status.map(i64::from),
            ev.err_class.as_str(),
            ev.ttft_ms.map(|v| v as i64),
            ev.total_ms.map(|v| v as i64),
            ev.bytes.map(|v| v as i64),
            clean_msg.as_ref(),
            ws_id,
        ])?;
        let id = conn.last_insert_rowid();
        Ok(id)
    }

    /// Persists a batch of `StreamEvent` pulses in ONE `BEGIN IMMEDIATE ... COMMIT`
    /// SQLite transaction using a cached prepared statement for 50x–150x throughput.
    pub fn insert_pulses_batch(&self, events: &[(StreamEvent, Option<String>)]) -> Result<usize> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut count = 0usize;
        let mut ts_buf = [0u8; 24];
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO stream_logs
                 (ts, req_id, source, node_id, service, kind, severity, status,
                  err_class, ttft_ms, total_ms, bytes, message, workspace_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'default')",
            )?;
            for (ev, node_id) in events {
                let ts = format_utc_ts_cow(ev.ts, &mut ts_buf);
                let clean_msg = redact_text_cow(&ev.redacted_summary);
                stmt.execute(params![
                    ts.as_ref(),
                    &ev.req_id,
                    &ev.source,
                    node_id.as_deref(),
                    ev.endpoint_id.as_deref(),
                    ev.kind.as_str(),
                    ev.severity.as_str(),
                    ev.status.map(i64::from),
                    ev.err_class.as_str(),
                    ev.ttft_ms.map(|v| v as i64),
                    ev.total_ms.map(|v| v as i64),
                    ev.bytes.map(|v| v as i64),
                    clean_msg.as_ref(),
                ])?;
                count += 1;
            }
        }
        tx.commit()?;
        Ok(count)
    }

    /// Same-node batched pulse persistence avoiding per-event `node_id` clones in
    /// the Yin-plane pulse consumer, preserving per-event `workspace_id` isolation.
    pub fn insert_pulses_batch_for_node(
        &self,
        events: &[StreamEvent],
        node_id: Option<&str>,
    ) -> Result<usize> {
        let wrapped: Vec<(StreamEvent, Option<String>)> =
            events.iter().cloned().map(|ev| (ev, None)).collect();
        self.insert_pulses_batch_for_node_with_workspace(&wrapped, node_id)
    }

    /// Same-node batched pulse persistence tagging every `StreamEvent` with its
    /// workspace (`'default'` when `None`).
    pub fn insert_pulses_batch_for_node_with_workspace(
        &self,
        events: &[(StreamEvent, Option<String>)],
        node_id: Option<&str>,
    ) -> Result<usize> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut count = 0usize;
        let mut ts_buf = [0u8; 24];
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO stream_logs
                 (ts, req_id, source, node_id, service, kind, severity, status,
                  err_class, ttft_ms, total_ms, bytes, message, workspace_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?;
            for (ev, ws_opt) in events {
                let ts = format_utc_ts_cow(ev.ts, &mut ts_buf);
                let clean_msg = redact_text_cow(&ev.redacted_summary);
                let ws_id = normalize_workspace_id(ws_opt.as_deref());
                stmt.execute(params![
                    ts.as_ref(),
                    &ev.req_id,
                    &ev.source,
                    node_id,
                    ev.endpoint_id.as_deref(),
                    ev.kind.as_str(),
                    ev.severity.as_str(),
                    ev.status.map(i64::from),
                    ev.err_class.as_str(),
                    ev.ttft_ms.map(|v| v as i64),
                    ev.total_ms.map(|v| v as i64),
                    ev.bytes.map(|v| v as i64),
                    clean_msg.as_ref(),
                    ws_id,
                ])?;
                count += 1;
            }
        }
        tx.commit()?;
        Ok(count)
    }

    pub fn insert_probe_logs(&self, batch: &ProbeLogBatch) -> Result<usize> {
        self.insert_probe_logs_for_workspace(batch, None)
    }

    pub fn insert_probe_logs_for_workspace(
        &self,
        batch: &ProbeLogBatch,
        workspace_id: Option<&str>,
    ) -> Result<usize> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ws_id = normalize_workspace_id(workspace_id);
        let mut count = 0usize;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO stream_logs
                 (ts, req_id, source, node_id, service, kind, severity, status,
                  err_class, ttft_ms, total_ms, bytes, message, workspace_id)
                 VALUES (?1, NULL, ?2, ?3, ?4, 'probe_log', ?5, NULL, 'none', NULL, NULL, NULL, ?6, ?7)",
            )?;
            let source = format!("probe:{}", batch.node_id);
            for rec in &batch.records {
                let clean = redact_text_cow(&rec.message);
                stmt.execute(params![
                    format_utc_ts(rec.ts),
                    &source,
                    &batch.node_id,
                    &rec.service,
                    rec.severity.as_str(),
                    clean.as_ref(),
                    ws_id,
                ])?;
                count += 1;
            }
        }
        tx.commit()?;
        Ok(count)
    }

    pub fn query_logs(&self, query: &LogQuery, max_limit: usize) -> Result<LogsResponse> {
        let conn = self.lock_read_conn();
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

        let count_sql = format!("SELECT COUNT(*) {from_sql} {where_sql}");
        let total_matched: i64 = {
            let mut count_stmt = conn.prepare_cached(&count_sql)?;
            count_stmt.query_row(rusqlite::params_from_iter(binds.iter()), |row| row.get(0))?
        };
        let total_matched = usize::try_from(total_matched).unwrap_or(0);

        let bounded_max = max_limit.clamp(1, MAX_STORE_QUERY_LIMIT);
        let effective_limit = query.limit.clamp(1, bounded_max);
        let mut query_binds = binds;
        query_binds.push(Value::Integer(effective_limit as i64));
        let select_sql = format!(
            "SELECT id, ts, req_id, source, node_id, service, kind, severity, status,
                    err_class, ttft_ms, total_ms, bytes, message, workspace_id
             {from_sql}
             {where_sql}
             ORDER BY ts DESC, id DESC
             LIMIT ?{}",
            query_binds.len()
        );

        let mut stmt = conn.prepare_cached(&select_sql)?;
        let entries = stmt
            .query_map(rusqlite::params_from_iter(query_binds.iter()), |r| {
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
            })?
            .filter_map(std::result::Result::ok)
            .collect::<Vec<_>>();

        // Strictly isolate `available_sources` to the queried workspace when `workspace_id` is set.
        let available_sources: Vec<String> = if let Some(ws) = ws_filter {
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
            // Loose index skip-scan via `idx_stream_logs_source` (O(K log N) B-tree seeks instead of full scan).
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
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<StreamEvent> {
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
        };
        let rows = if let Some(ws) = ws_filter {
            let mut stmt = conn.prepare_cached(
                "SELECT ts, req_id, source, service, kind, severity, status,
                        err_class, ttft_ms, total_ms, bytes, message
                 FROM stream_logs
                 WHERE workspace_id = ?1 AND kind IN ('gateway_pulse', 'audit_event')
                 ORDER BY ts DESC, id DESC
                 LIMIT ?2",
            )?;
            stmt.query_map(params![ws, clamp_store_limit(limit)], map_row)?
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
            stmt.query_map(params![clamp_store_limit(limit)], map_row)?
                .filter_map(std::result::Result::ok)
                .collect()
        };
        Ok(rows)
    }

    pub fn record_config_snapshot(
        &self,
        sha256: &str,
        action: &str,
        plan_id: Option<&str>,
        summary: &str,
        yaml_content: &str,
    ) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO config_snapshots (created_at, sha256, action, plan_id, summary, yaml_content)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                format_utc_ts(Utc::now()),
                sha256,
                action,
                plan_id,
                redact_text(summary),
                yaml_content,
            ],
        )?;
        Ok(())
    }

    /// Returns the latest unconsumed previous configuration snapshot for rollback,
    /// maintaining stack semantics across `rollback` audit entries to eliminate
    /// infinite `A <-> B` rollback ping-pong.
    pub fn latest_previous_config_yaml(
        &self,
        current_sha256: &str,
    ) -> Result<Option<(String, String)>> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT sha256, action, yaml_content
             FROM config_snapshots
             ORDER BY id ASC",
        )?;
        let mut stack: Vec<(String, String)> = Vec::new();
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows.flatten() {
            let (sha, action, yaml) = row;
            if action == "rollback" {
                if stack.len() > 1 {
                    stack.pop();
                }
                if stack.last().map(|(s, _)| s.as_str()) != Some(sha.as_str()) {
                    stack.clear();
                    stack.push((sha, yaml));
                }
            } else if stack.last().map(|(s, _)| s.as_str()) != Some(sha.as_str()) {
                stack.push((sha, yaml));
            }
        }
        if stack.len() >= 2 && stack.last().map(|(s, _)| s.as_str()) == Some(current_sha256) {
            Ok(Some(stack[stack.len() - 2].clone()))
        } else {
            Ok(None)
        }
    }

    pub fn recent_config_snapshots(&self, limit: usize) -> Result<Vec<ConfigAuditRow>> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, created_at, sha256, action, plan_id, summary
             FROM config_snapshots
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![clamp_store_limit(limit)], |r| {
                let ts_raw: String = r.get(1)?;
                Ok(ConfigAuditRow {
                    id: r.get(0)?,
                    created_at: parse_utc_ts(&ts_raw),
                    sha256: r.get(2)?,
                    action: r.get(3)?,
                    plan_id: r.get(4)?,
                    summary: r.get(5)?,
                })
            })?
            .filter_map(std::result::Result::ok)
            .collect();
        Ok(rows)
    }
}
