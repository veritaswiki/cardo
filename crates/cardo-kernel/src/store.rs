//! Yin-plane SQLite WAL persistence store for Cardo:
//! - Strict `0700` data directory and `0600` SQLite file permissions
//! - Edge probe heartbeats (survives restarts)
//! - 7-day rolling metric history
//! - Unified redacted stream logs & gateway pulses
//! - Declarative configuration audit snapshots

use anyhow::{Context, Result};
use cardo_core::crypto::ensure_dir_0700;
use cardo_core::model::{
    ErrorClass, LogEntry, LogQuery, LogsResponse, ProbeHeartbeat, ProbeLogBatch, Severity,
    StreamEvent, StreamKind,
};
use cardo_core::redact::redact_text;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use rusqlite::{Connection, params, types::Value};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

const DEFAULT_RETENTION_DAYS: i64 = 7;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct MetricPoint {
    pub ts: DateTime<Utc>,
    pub node_id: String,
    pub cpu_user_pct: Option<f64>,
    pub cpu_steal_pct: Option<f64>,
    pub mem_used_mib: Option<u64>,
    pub mem_total_mib: Option<u64>,
    pub root_disk_pct: Option<u8>,
    pub active_streams: usize,
    pub dropped_events: u64,
    pub rss_kib: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigAuditRow {
    pub id: i64,
    pub created_at: DateTime<Utc>,
    pub sha256: String,
    pub action: String,
    pub plan_id: Option<String>,
    pub summary: String,
}

pub struct KernelStore {
    db_path: PathBuf,
    retention_days: i64,
    conn: Mutex<Connection>,
}

fn format_utc_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn parse_utc_ts(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn set_file_0600(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("failed enforcing 0600 on {}", path.display()))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn stream_kind_to_str(kind: StreamKind) -> &'static str {
    match kind {
        StreamKind::SystemdLog => "systemd_log",
        StreamKind::FileLog => "file_log",
        StreamKind::ProbeLog => "probe_log",
        StreamKind::GatewayPulse => "gateway_pulse",
        StreamKind::AuditEvent => "audit_event",
    }
}

fn str_to_stream_kind(raw: &str) -> StreamKind {
    match raw {
        "systemd_log" => StreamKind::SystemdLog,
        "file_log" => StreamKind::FileLog,
        "probe_log" => StreamKind::ProbeLog,
        "audit_event" => StreamKind::AuditEvent,
        _ => StreamKind::GatewayPulse,
    }
}

fn severity_to_str(sev: Severity) -> &'static str {
    match sev {
        Severity::Ok => "ok",
        Severity::Warn => "warn",
        Severity::Critical => "critical",
        Severity::Unknown => "unknown",
    }
}

fn str_to_severity(raw: &str) -> Severity {
    match raw {
        "ok" => Severity::Ok,
        "warn" => Severity::Warn,
        "critical" => Severity::Critical,
        _ => Severity::Unknown,
    }
}

fn err_class_to_str(ec: ErrorClass) -> &'static str {
    match ec {
        ErrorClass::None => "none",
        ErrorClass::AuthDenied => "auth_denied",
        ErrorClass::PolicyBlocked => "policy_blocked",
        ErrorClass::BadHeader => "bad_header",
        ErrorClass::UpstreamTimeout => "upstream_timeout",
        ErrorClass::UpstreamError => "upstream_error",
        ErrorClass::RateLimited => "rate_limited",
        ErrorClass::BudgetExceeded => "budget_exceeded",
        ErrorClass::Truncated => "truncated",
        ErrorClass::ConfigInvalid => "config_invalid",
        ErrorClass::Internal => "internal",
    }
}

fn str_to_err_class(raw: &str) -> ErrorClass {
    match raw {
        "auth_denied" => ErrorClass::AuthDenied,
        "policy_blocked" => ErrorClass::PolicyBlocked,
        "bad_header" => ErrorClass::BadHeader,
        "upstream_timeout" => ErrorClass::UpstreamTimeout,
        "upstream_error" => ErrorClass::UpstreamError,
        "rate_limited" => ErrorClass::RateLimited,
        "budget_exceeded" => ErrorClass::BudgetExceeded,
        "truncated" => ErrorClass::Truncated,
        "config_invalid" => ErrorClass::ConfigInvalid,
        "internal" => ErrorClass::Internal,
        _ => ErrorClass::None,
    }
}

impl KernelStore {
    pub fn open(
        data_dir: &Path,
        custom_db_path: Option<&Path>,
        retention_days: u32,
    ) -> Result<Self> {
        ensure_dir_0700(data_dir)?;

        let db_path = match custom_db_path {
            Some(p) => {
                if let Some(parent) = p.parent()
                    && !parent.as_os_str().is_empty()
                {
                    ensure_dir_0700(parent)?;
                }
                p.to_path_buf()
            }
            None => data_dir.join("cardo.db"),
        };

        let conn = Connection::open(&db_path)
            .with_context(|| format!("failed opening sqlite database {}", db_path.display()))?;

        // Enforce 0600 on database file before creating WAL files.
        set_file_0600(&db_path)?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;

             CREATE TABLE IF NOT EXISTS probe_heartbeats (
                 node_id TEXT PRIMARY KEY,
                 payload TEXT NOT NULL,
                 updated_at TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS metrics_history (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts TEXT NOT NULL,
                 node_id TEXT NOT NULL,
                 cpu_user_pct REAL,
                 cpu_steal_pct REAL,
                 mem_used_mib INTEGER,
                 mem_total_mib INTEGER,
                 root_disk_pct INTEGER,
                 active_streams INTEGER NOT NULL DEFAULT 0,
                 dropped_events INTEGER NOT NULL DEFAULT 0,
                 rss_kib INTEGER
             );
             CREATE INDEX IF NOT EXISTS idx_metrics_history_ts ON metrics_history(ts);

             CREATE TABLE IF NOT EXISTS stream_logs (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts TEXT NOT NULL,
                 req_id TEXT,
                 source TEXT NOT NULL,
                 node_id TEXT,
                 service TEXT,
                 kind TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 status INTEGER,
                 err_class TEXT NOT NULL,
                 ttft_ms INTEGER,
                 total_ms INTEGER,
                 bytes INTEGER,
                 message TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_stream_logs_ts ON stream_logs(ts DESC, id DESC);
             CREATE INDEX IF NOT EXISTS idx_stream_logs_source ON stream_logs(source);
             CREATE INDEX IF NOT EXISTS idx_stream_logs_kind ON stream_logs(kind);

             CREATE TABLE IF NOT EXISTS config_snapshots (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 created_at TEXT NOT NULL,
                 sha256 TEXT NOT NULL,
                 action TEXT NOT NULL,
                 plan_id TEXT,
                 summary TEXT NOT NULL,
                 yaml_content TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_config_snapshots_id ON config_snapshots(id DESC);",
        )
        .context("failed initializing Cardo SQLite schema")?;

        // Restrict SQLite auxiliary WAL/SHM files too when present.
        set_file_0600(&db_path)?;
        let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
        let shm_path = PathBuf::from(format!("{}-shm", db_path.display()));
        let _ = set_file_0600(&wal_path);
        let _ = set_file_0600(&shm_path);

        let effective_retention = if retention_days == 0 {
            DEFAULT_RETENTION_DAYS
        } else {
            i64::from(retention_days)
        };

        Ok(Self {
            db_path,
            retention_days: effective_retention,
            conn: Mutex::new(conn),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn upsert_heartbeat(&self, hb: &ProbeHeartbeat) -> Result<()> {
        let conn = self.lock_conn();
        let payload = serde_json::to_string(hb).context("failed serializing probe heartbeat")?;
        conn.execute(
            "INSERT INTO probe_heartbeats (node_id, payload, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(node_id) DO UPDATE SET
                 payload = excluded.payload,
                 updated_at = excluded.updated_at",
            params![hb.node_id, payload, format_utc_ts(hb.timestamp)],
        )
        .context("failed upserting probe heartbeat")?;
        Ok(())
    }

    pub fn load_heartbeats(&self) -> Result<HashMap<String, ProbeHeartbeat>> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare("SELECT node_id, payload FROM probe_heartbeats")?;
        let mut out = HashMap::new();
        let rows = stmt.query_map([], |row| {
            let id: String = row.get(0)?;
            let payload: String = row.get(1)?;
            Ok((id, payload))
        })?;
        for row in rows.flatten() {
            if let Ok(hb) = serde_json::from_str::<ProbeHeartbeat>(&row.1) {
                out.insert(row.0, hb);
            }
        }
        Ok(out)
    }

    pub fn insert_metric_point(&self, pt: &MetricPoint) -> Result<()> {
        let conn = self.lock_conn();
        let ts = format_utc_ts(pt.ts);
        let cutoff = format_utc_ts(pt.ts - Duration::days(self.retention_days));

        conn.execute(
            "INSERT INTO metrics_history
             (ts, node_id, cpu_user_pct, cpu_steal_pct, mem_used_mib, mem_total_mib,
              root_disk_pct, active_streams, dropped_events, rss_kib)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                ts,
                pt.node_id,
                pt.cpu_user_pct,
                pt.cpu_steal_pct,
                pt.mem_used_mib.map(|v| v as i64),
                pt.mem_total_mib.map(|v| v as i64),
                pt.root_disk_pct.map(i64::from),
                pt.active_streams as i64,
                pt.dropped_events as i64,
                pt.rss_kib.map(|v| v as i64),
            ],
        )?;
        conn.execute("DELETE FROM metrics_history WHERE ts < ?1", params![cutoff])?;
        Ok(())
    }

    pub fn recent_metrics(&self, limit: usize) -> Result<Vec<MetricPoint>> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT ts, node_id, cpu_user_pct, cpu_steal_pct, mem_used_mib, mem_total_mib,
                    root_disk_pct, active_streams, dropped_events, rss_kib
             FROM metrics_history
             ORDER BY ts DESC, id DESC
             LIMIT ?1",
        )?;
        let mut rows = stmt
            .query_map(params![limit.max(1) as i64], |r| {
                let ts_raw: String = r.get(0)?;
                let mem_used: Option<i64> = r.get(4)?;
                let mem_total: Option<i64> = r.get(5)?;
                let disk_pct: Option<i64> = r.get(6)?;
                let active: i64 = r.get(7)?;
                let dropped: i64 = r.get(8)?;
                let rss: Option<i64> = r.get(9)?;
                Ok(MetricPoint {
                    ts: parse_utc_ts(&ts_raw),
                    node_id: r.get(1)?,
                    cpu_user_pct: r.get(2)?,
                    cpu_steal_pct: r.get(3)?,
                    mem_used_mib: mem_used.and_then(|v| u64::try_from(v).ok()),
                    mem_total_mib: mem_total.and_then(|v| u64::try_from(v).ok()),
                    root_disk_pct: disk_pct.map(|v| v.clamp(0, 100) as u8),
                    active_streams: usize::try_from(active).unwrap_or(0),
                    dropped_events: u64::try_from(dropped).unwrap_or(0),
                    rss_kib: rss.and_then(|v| u64::try_from(v).ok()),
                })
            })?
            .filter_map(std::result::Result::ok)
            .collect::<Vec<_>>();
        rows.reverse();
        Ok(rows)
    }

    pub fn insert_log_entry(&self, entry: &LogEntry) -> Result<i64> {
        let conn = self.lock_conn();
        let ts = format_utc_ts(entry.ts);
        let cutoff = format_utc_ts(entry.ts - Duration::days(self.retention_days));
        let clean_msg = redact_text(&entry.message);

        conn.execute(
            "INSERT INTO stream_logs
             (ts, req_id, source, node_id, service, kind, severity, status,
              err_class, ttft_ms, total_ms, bytes, message)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                ts,
                entry.req_id,
                entry.source,
                entry.node_id,
                entry.service,
                stream_kind_to_str(entry.kind),
                severity_to_str(entry.severity),
                entry.status.map(i64::from),
                err_class_to_str(entry.err_class),
                entry.ttft_ms.map(|v| v as i64),
                entry.total_ms.map(|v| v as i64),
                entry.bytes.map(|v| v as i64),
                clean_msg,
            ],
        )?;
        let id = conn.last_insert_rowid();
        conn.execute("DELETE FROM stream_logs WHERE ts < ?1", params![cutoff])?;
        Ok(id)
    }

    pub fn insert_stream_event(&self, ev: &StreamEvent) -> Result<i64> {
        let entry = LogEntry {
            id: None,
            ts: ev.ts,
            req_id: Some(ev.req_id.clone()),
            source: ev.source.clone(),
            node_id: None,
            service: ev.endpoint_id.clone(),
            kind: ev.kind,
            severity: ev.severity,
            status: ev.status,
            err_class: ev.err_class,
            ttft_ms: ev.ttft_ms,
            total_ms: ev.total_ms,
            bytes: ev.bytes,
            message: redact_text(&ev.redacted_summary),
        };
        self.insert_log_entry(&entry)
    }

    pub fn insert_probe_logs(&self, batch: &ProbeLogBatch) -> Result<usize> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let cutoff = format_utc_ts(Utc::now() - Duration::days(self.retention_days));
        let mut count = 0usize;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO stream_logs
                 (ts, req_id, source, node_id, service, kind, severity, status,
                  err_class, ttft_ms, total_ms, bytes, message)
                 VALUES (?1, NULL, ?2, ?3, ?4, 'probe_log', ?5, NULL, 'none', NULL, NULL, NULL, ?6)",
            )?;
            let source = format!("probe:{}", batch.node_id);
            for rec in &batch.records {
                let clean = redact_text(&rec.message);
                stmt.execute(params![
                    format_utc_ts(rec.ts),
                    &source,
                    &batch.node_id,
                    &rec.service,
                    severity_to_str(rec.severity),
                    clean,
                ])?;
                count += 1;
            }
        }
        tx.execute("DELETE FROM stream_logs WHERE ts < ?1", params![cutoff])?;
        tx.commit()?;
        Ok(count)
    }

    pub fn query_logs(&self, query: &LogQuery, max_limit: usize) -> Result<LogsResponse> {
        let conn = self.lock_conn();
        let mut clauses: Vec<String> = Vec::new();
        let mut binds: Vec<Value> = Vec::new();

        if let Some(ref source) = query.source
            && !source.trim().is_empty()
        {
            binds.push(Value::Text(source.trim().to_string()));
            clauses.push(format!("source = ?{}", binds.len()));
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
            binds.push(Value::Text(stream_kind_to_str(kind).to_string()));
            clauses.push(format!("kind = ?{}", binds.len()));
        }
        if query.only_errors {
            clauses.push(
                "(severity IN ('warn', 'critical') OR err_class != 'none' OR (status IS NOT NULL AND status >= 400))"
                    .to_string(),
            );
        }
        if let Some(ref kw) = query.keyword
            && !kw.trim().is_empty()
        {
            binds.push(Value::Text(format!("%{}%", kw.trim())));
            clauses.push(format!(
                "(message LIKE ?{idx} OR source LIKE ?{idx} OR COALESCE(service, '') LIKE ?{idx} OR err_class LIKE ?{idx})",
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

        let count_sql = format!("SELECT COUNT(*) FROM stream_logs {where_sql}");
        let total_matched: i64 = conn.query_row(
            &count_sql,
            rusqlite::params_from_iter(binds.iter()),
            |row| row.get(0),
        )?;
        let total_matched = usize::try_from(total_matched).unwrap_or(0);

        let effective_limit = query.limit.clamp(1, max_limit.max(1));
        let mut query_binds = binds;
        query_binds.push(Value::Integer(effective_limit as i64));
        let select_sql = format!(
            "SELECT id, ts, req_id, source, node_id, service, kind, severity, status,
                    err_class, ttft_ms, total_ms, bytes, message
             FROM stream_logs
             {where_sql}
             ORDER BY ts DESC, id DESC
             LIMIT ?{}",
            query_binds.len()
        );

        let mut stmt = conn.prepare(&select_sql)?;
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
                Ok(LogEntry {
                    id: Some(id),
                    ts: parse_utc_ts(&ts_raw),
                    req_id: r.get(2)?,
                    source: r.get(3)?,
                    node_id: r.get(4)?,
                    service: r.get(5)?,
                    kind: str_to_stream_kind(&kind_raw),
                    severity: str_to_severity(&sev_raw),
                    status: status.and_then(|v| u16::try_from(v).ok()),
                    err_class: str_to_err_class(&err_raw),
                    ttft_ms: ttft.and_then(|v| u64::try_from(v).ok()),
                    total_ms: total.and_then(|v| u64::try_from(v).ok()),
                    bytes: bytes.and_then(|v| u64::try_from(v).ok()),
                    message: r.get(13)?,
                })
            })?
            .filter_map(std::result::Result::ok)
            .collect::<Vec<_>>();

        let mut src_stmt =
            conn.prepare("SELECT DISTINCT source FROM stream_logs ORDER BY source ASC")?;
        let available_sources: Vec<String> = src_stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .filter_map(std::result::Result::ok)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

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
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT ts, req_id, source, service, kind, severity, status,
                    err_class, ttft_ms, total_ms, bytes, message
             FROM stream_logs
             WHERE kind IN ('gateway_pulse', 'audit_event')
             ORDER BY ts DESC, id DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit.max(1) as i64], |r| {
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
                    kind: str_to_stream_kind(&kind_raw),
                    severity: str_to_severity(&sev_raw),
                    status: status.and_then(|v| u16::try_from(v).ok()),
                    err_class: str_to_err_class(&err_raw),
                    ttft_ms: ttft.and_then(|v| u64::try_from(v).ok()),
                    total_ms: total.and_then(|v| u64::try_from(v).ok()),
                    bytes: bytes.and_then(|v| u64::try_from(v).ok()),
                    redacted_summary: r.get(11)?,
                })
            })?
            .filter_map(std::result::Result::ok)
            .collect();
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

    pub fn latest_previous_config_yaml(
        &self,
        current_sha256: &str,
    ) -> Result<Option<(String, String)>> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT sha256, yaml_content
             FROM config_snapshots
             WHERE sha256 != ?1
             ORDER BY id DESC
             LIMIT 1",
        )?;
        let mut rows = stmt.query(params![current_sha256])?;
        if let Some(row) = rows.next()? {
            let sha: String = row.get(0)?;
            let yaml: String = row.get(1)?;
            Ok(Some((sha, yaml)))
        } else {
            Ok(None)
        }
    }

    pub fn recent_config_snapshots(&self, limit: usize) -> Result<Vec<ConfigAuditRow>> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, created_at, sha256, action, plan_id, summary
             FROM config_snapshots
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit.max(1) as i64], |r| {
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

#[cfg(test)]
mod tests {
    use super::*;
    use cardo_core::crypto::verify_mode_0600;
    use cardo_core::model::ProbeLogRecord;

    #[test]
    fn enforces_0700_dir_0600_db_and_persists_redacted_logs_and_metrics() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("cardo-data");
        let store = KernelStore::open(&data_dir, None, 7).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dmode = std::fs::metadata(&data_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dmode, 0o700);
        }
        verify_mode_0600(store.db_path()).unwrap();

        let now = Utc::now();
        store
            .insert_metric_point(&MetricPoint {
                ts: now - Duration::days(8),
                node_id: "hub-local".into(),
                cpu_user_pct: Some(50.0),
                cpu_steal_pct: Some(1.0),
                mem_used_mib: Some(256),
                mem_total_mib: Some(1024),
                root_disk_pct: Some(40),
                active_streams: 0,
                dropped_events: 0,
                rss_kib: Some(16000),
            })
            .unwrap();
        store
            .insert_metric_point(&MetricPoint {
                ts: now,
                node_id: "hub-local".into(),
                cpu_user_pct: Some(10.0),
                cpu_steal_pct: Some(0.5),
                mem_used_mib: Some(300),
                mem_total_mib: Some(1024),
                root_disk_pct: Some(42),
                active_streams: 2,
                dropped_events: 1,
                rss_kib: Some(18000),
            })
            .unwrap();

        let metrics = store.recent_metrics(10).unwrap();
        assert_eq!(metrics.len(), 1);
        assert_eq!(metrics[0].active_streams, 2);

        let secret_token = ["sk", "-", "supersecretvalue1234567890"].concat();
        store
            .insert_probe_logs(&ProbeLogBatch {
                node_id: "edge-1".into(),
                sent_at: now,
                records: vec![ProbeLogRecord {
                    ts: now,
                    service: "sing-box".into(),
                    severity: Severity::Warn,
                    message: format!("upstream auth failed with {secret_token}"),
                }],
            })
            .unwrap();

        let logs = store
            .query_logs(
                &LogQuery {
                    node_id: Some("edge-1".into()),
                    only_errors: true,
                    ..LogQuery::default()
                },
                100,
            )
            .unwrap();
        assert_eq!(logs.total_matched, 1);
        assert!(!logs.entries[0].message.contains(&secret_token));
        assert!(logs.entries[0].message.contains("[REDACTED_TOKEN]"));
    }
}
