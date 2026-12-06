//! Yin-plane SQLite WAL persistence store for Cardo:
//! - Strict `0700` data directory and `0600` SQLite file permissions
//! - Multi-tenant users, OAuth identities, workspaces, RBAC members, invites, sessions, and scoped PATs
//! - Edge probe heartbeats (survives restarts, workspace-scoped)
//! - 7-day rolling metric history
//! - Unified redacted stream logs & gateway pulses (workspace-scoped)
//! - Declarative configuration audit snapshots

mod tenants;

pub use tenants::{
    ActiveApiTokenRow, OAuthLoginStateRow, OAuthUpsertParams, RegisterUserParams,
    SessionAuthRecord, TenantStoreError, UserRow, WorkspaceRow,
};

pub const DEFAULT_WORKSPACE_ID: &str = "default";
/// Hard upper bound on SQLite `LIMIT` clauses to prevent `usize::MAX as i64 == -1`
/// (which SQLite interprets as unlimited rows) and unbounded read amplification.
pub const MAX_STORE_QUERY_LIMIT: usize = 5_000;

fn clamp_store_limit(limit: usize) -> i64 {
    limit.clamp(1, MAX_STORE_QUERY_LIMIT) as i64
}

use anyhow::{Context, Result};
use cardo_core::crypto::{ensure_dir_0700, set_file_0600};
use cardo_core::model::{
    ErrorClass, LogEntry, LogQuery, LogsResponse, ProbeHeartbeat, ProbeLogBatch, Severity,
    StreamEvent, StreamKind,
};
use cardo_core::redact::{redact_text, redact_text_cow};
use chrono::{DateTime, Datelike, Duration, SecondsFormat, Timelike, Utc};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params, types::Value};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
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
    /// Dedicated write connection (WAL mode, serialized mutations).
    conn: Mutex<Connection>,
    /// Dedicated read-only WAL connection so `/api/logs` & metric reads NEVER
    /// block Yang-to-Yin pulse batch ingestion.
    read_conn: Mutex<Connection>,
}

fn normalize_workspace_id(ws: Option<&str>) -> &str {
    ws.map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_WORKSPACE_ID)
}

fn format_utc_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Millis, true)
}

#[inline]
fn write_2digits(buf: &mut [u8], pos: usize, val: u32) {
    buf[pos] = b'0' + ((val / 10) % 10) as u8;
    buf[pos + 1] = b'0' + (val % 10) as u8;
}

/// Zero-allocation RFC-3339 millisecond UTC formatter (`YYYY-MM-DDTHH:MM:SS.mmmZ`)
/// matching `DateTime::to_rfc3339_opts(SecondsFormat::Millis, true)` bit-for-bit.
#[inline]
fn format_utc_ts_buf(ts: DateTime<Utc>, buf: &mut [u8; 24]) -> Option<&str> {
    let year = ts.year();
    if !(0..=9999).contains(&year) {
        return None;
    }
    let y = year as u32;
    let ms = ts.timestamp_subsec_millis().min(999);
    buf[0] = b'0' + (y / 1000) as u8;
    buf[1] = b'0' + ((y / 100) % 10) as u8;
    buf[2] = b'0' + ((y / 10) % 10) as u8;
    buf[3] = b'0' + (y % 10) as u8;
    buf[4] = b'-';
    write_2digits(buf, 5, ts.month());
    buf[7] = b'-';
    write_2digits(buf, 8, ts.day());
    buf[10] = b'T';
    write_2digits(buf, 11, ts.hour());
    buf[13] = b':';
    write_2digits(buf, 14, ts.minute());
    buf[16] = b':';
    write_2digits(buf, 17, ts.second());
    buf[19] = b'.';
    buf[20] = b'0' + (ms / 100) as u8;
    buf[21] = b'0' + ((ms / 10) % 10) as u8;
    buf[22] = b'0' + (ms % 10) as u8;
    buf[23] = b'Z';
    std::str::from_utf8(buf).ok()
}

#[inline]
fn format_utc_ts_cow<'a>(ts: DateTime<Utc>, buf: &'a mut [u8; 24]) -> Cow<'a, str> {
    match format_utc_ts_buf(ts, buf) {
        Some(s) => Cow::Borrowed(s),
        None => Cow::Owned(format_utc_ts(ts)),
    }
}

fn parse_utc_ts(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn escape_like_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '%' => out.push_str("\\%"),
            '_' => out.push_str("\\_"),
            other => out.push(other),
        }
    }
    out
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
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -1000;
             PRAGMA mmap_size = 0;
             PRAGMA busy_timeout = 5000;
             PRAGMA wal_autocheckpoint = 1000;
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
                 message TEXT NOT NULL,
                 is_error INTEGER GENERATED ALWAYS AS (
                     CASE WHEN severity IN ('warn', 'critical')
                               OR err_class != 'none'
                               OR (status IS NOT NULL AND status >= 400)
                          THEN 1 ELSE 0 END
                 ) VIRTUAL
             );

             CREATE TABLE IF NOT EXISTS config_snapshots (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 created_at TEXT NOT NULL,
                 sha256 TEXT NOT NULL,
                 action TEXT NOT NULL,
                 plan_id TEXT,
                 summary TEXT NOT NULL,
                 yaml_content TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_config_snapshots_id ON config_snapshots(id DESC);

             CREATE TABLE IF NOT EXISTS users (
                 id TEXT PRIMARY KEY,
                 username TEXT NOT NULL UNIQUE,
                 email TEXT UNIQUE,
                 display_name TEXT NOT NULL,
                 avatar_url TEXT,
                 password_hash TEXT,
                 is_superadmin INTEGER NOT NULL DEFAULT 0,
                 disabled INTEGER NOT NULL DEFAULT 0,
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_users_username_nocase ON users(username COLLATE NOCASE);
             CREATE INDEX IF NOT EXISTS idx_users_email_nocase
                 ON users(email COLLATE NOCASE)
                 WHERE email IS NOT NULL;

             CREATE TABLE IF NOT EXISTS oauth_identities (
                 provider TEXT NOT NULL,
                 provider_sub TEXT NOT NULL,
                 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                 email TEXT,
                 login TEXT,
                 avatar_url TEXT,
                 created_at TEXT NOT NULL,
                 PRIMARY KEY (provider, provider_sub)
             );
             CREATE INDEX IF NOT EXISTS idx_oauth_identities_user ON oauth_identities(user_id);

             CREATE TABLE IF NOT EXISTS workspaces (
                 id TEXT PRIMARY KEY,
                 slug TEXT NOT NULL UNIQUE,
                 name TEXT NOT NULL,
                 is_personal INTEGER NOT NULL DEFAULT 0,
                 owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                 resources_json TEXT NOT NULL DEFAULT '{}',
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_workspaces_owner ON workspaces(owner_user_id);

             CREATE TABLE IF NOT EXISTS workspace_members (
                 workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                 role TEXT NOT NULL,
                 joined_at TEXT NOT NULL,
                 PRIMARY KEY (workspace_id, user_id)
             );
             CREATE INDEX IF NOT EXISTS idx_workspace_members_user ON workspace_members(user_id);

             CREATE TABLE IF NOT EXISTS workspace_invites (
                 id TEXT PRIMARY KEY,
                 workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                 code_hash TEXT NOT NULL UNIQUE,
                 code_preview TEXT NOT NULL,
                 role TEXT NOT NULL,
                 created_by TEXT NOT NULL,
                 max_uses INTEGER NOT NULL DEFAULT 1,
                 uses INTEGER NOT NULL DEFAULT 0,
                 expires_at TEXT NOT NULL,
                 created_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_workspace_invites_ws
                 ON workspace_invites(workspace_id, created_at DESC);

             CREATE TABLE IF NOT EXISTS user_sessions (
                 id TEXT PRIMARY KEY,
                 token_hash TEXT NOT NULL UNIQUE,
                 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                 active_workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                 user_agent TEXT,
                 expires_at TEXT NOT NULL,
                 created_at TEXT NOT NULL,
                 last_seen_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id);
             CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions(expires_at);

             CREATE TABLE IF NOT EXISTS workspace_api_tokens (
                 id TEXT PRIMARY KEY,
                 workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                 name TEXT NOT NULL,
                 token_hash TEXT NOT NULL UNIQUE,
                 prefix TEXT NOT NULL,
                 scopes_json TEXT NOT NULL DEFAULT '[]',
                 allowed_routes_json TEXT NOT NULL DEFAULT '[]',
                 expires_at TEXT,
                 last_used_at TEXT,
                 revoked_at TEXT,
                 created_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_workspace_api_tokens_ws
                 ON workspace_api_tokens(workspace_id)
                 WHERE revoked_at IS NULL;

             CREATE TABLE IF NOT EXISTS oauth_login_states (
                 state TEXT PRIMARY KEY,
                 provider TEXT NOT NULL,
                 pkce_verifier TEXT NOT NULL,
                 redirect_to TEXT NOT NULL,
                 expires_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_oauth_login_states_expires
                 ON oauth_login_states(expires_at);",
        )
        .context("failed initializing Cardo SQLite schema")?;

        // Backward-compatible upgrade for pre-existing v0.2.0 databases:
        // guarded ALTER TABLE adding `workspace_id` to `stream_logs`, `probe_heartbeats`, `config_snapshots`.
        for table in ["stream_logs", "probe_heartbeats", "config_snapshots"] {
            let has_ws = {
                let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
                stmt.query_map([], |r| r.get::<_, String>(1))?
                    .filter_map(std::result::Result::ok)
                    .any(|col| col == "workspace_id")
            };
            if !has_ws {
                conn.execute_batch(&format!(
                    "ALTER TABLE {table} ADD COLUMN workspace_id TEXT NOT NULL DEFAULT 'default';"
                ))
                .with_context(|| format!("failed adding workspace_id column to {table}"))?;
            }
        }

        // Backward-compatible upgrade for pre-existing databases lacking the
        // virtual `is_error` column (`table_xinfo` includes generated columns).
        let has_is_error = {
            let mut stmt = conn.prepare("PRAGMA table_xinfo(stream_logs)")?;
            stmt.query_map([], |r| r.get::<_, String>(1))?
                .filter_map(std::result::Result::ok)
                .any(|col| col == "is_error")
        };
        if !has_is_error {
            conn.execute_batch(
                "ALTER TABLE stream_logs ADD COLUMN is_error INTEGER GENERATED ALWAYS AS (
                     CASE WHEN severity IN ('warn', 'critical')
                               OR err_class != 'none'
                               OR (status IS NOT NULL AND status >= 400)
                          THEN 1 ELSE 0 END
                 ) VIRTUAL;",
            )
            .context("failed adding virtual is_error column to stream_logs")?;
        }

        // Lean, high-selectivity index set minimizing write amplification while
        // giving <1ms indexed plans for unfiltered, source, node, workspace, and only_errors queries.
        conn.execute_batch(
            "DROP INDEX IF EXISTS idx_stream_logs_err_source_ts;
             DROP INDEX IF EXISTS idx_stream_logs_kind;
             CREATE INDEX IF NOT EXISTS idx_stream_logs_ts ON stream_logs(ts DESC, id DESC);
             CREATE INDEX IF NOT EXISTS idx_stream_logs_source ON stream_logs(source);
             CREATE INDEX IF NOT EXISTS idx_stream_logs_source_nocase_ts
                 ON stream_logs(source COLLATE NOCASE, ts DESC, id DESC);
             CREATE INDEX IF NOT EXISTS idx_stream_logs_err_ts
                 ON stream_logs(ts DESC, id DESC, source COLLATE NOCASE)
                 WHERE is_error = 1;
             CREATE INDEX IF NOT EXISTS idx_stream_logs_node_ts
                 ON stream_logs(node_id, ts DESC, id DESC)
                 WHERE node_id IS NOT NULL;
             CREATE INDEX IF NOT EXISTS idx_stream_logs_ws_ts
                 ON stream_logs(workspace_id, ts DESC, id DESC);
             CREATE INDEX IF NOT EXISTS idx_stream_logs_ws_err_ts
                 ON stream_logs(workspace_id, ts DESC, id DESC)
                 WHERE is_error = 1;
             CREATE INDEX IF NOT EXISTS idx_probe_heartbeats_ws
                 ON probe_heartbeats(workspace_id, node_id);
             CREATE INDEX IF NOT EXISTS idx_config_snapshots_ws_id
                 ON config_snapshots(workspace_id, id DESC);",
        )
        .context("failed creating Cardo stream_logs indexes")?;

        // Restrict SQLite auxiliary WAL/SHM files too when present.
        set_file_0600(&db_path)?;
        let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
        let shm_path = PathBuf::from(format!("{}-shm", db_path.display()));
        let _ = set_file_0600(&wal_path);
        let _ = set_file_0600(&shm_path);

        let read_conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| {
            format!(
                "failed opening read-only sqlite connection {}",
                db_path.display()
            )
        })?;
        read_conn
            .execute_batch(
                "PRAGMA query_only = ON;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA cache_size = -1000;
                 PRAGMA mmap_size = 0;
                 PRAGMA busy_timeout = 5000;",
            )
            .context("failed configuring read-only sqlite pragmas")?;

        let effective_retention = if retention_days == 0 {
            DEFAULT_RETENTION_DAYS
        } else {
            i64::from(retention_days)
        };

        Ok(Self {
            db_path,
            retention_days: effective_retention,
            conn: Mutex::new(conn),
            read_conn: Mutex::new(read_conn),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub(super) fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn lock_read_conn(&self) -> MutexGuard<'_, Connection> {
        self.read_conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn upsert_heartbeat(&self, hb: &ProbeHeartbeat) -> Result<DateTime<Utc>> {
        let received_at = Utc::now();
        self.upsert_heartbeat_at(hb, received_at)?;
        Ok(received_at)
    }

    pub fn upsert_heartbeat_at(
        &self,
        hb: &ProbeHeartbeat,
        received_at: DateTime<Utc>,
    ) -> Result<()> {
        let conn = self.lock_conn();
        let ws_id = normalize_workspace_id(hb.workspace_id.as_deref());
        let payload = serde_json::to_string(hb).context("failed serializing probe heartbeat")?;
        conn.execute(
            "INSERT INTO probe_heartbeats (node_id, payload, updated_at, workspace_id)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(node_id) DO UPDATE SET
                 payload = excluded.payload,
                 updated_at = excluded.updated_at,
                 workspace_id = excluded.workspace_id",
            params![hb.node_id, payload, format_utc_ts(received_at), ws_id],
        )
        .context("failed upserting probe heartbeat")?;
        Ok(())
    }

    pub fn load_heartbeats(&self) -> Result<HashMap<String, (ProbeHeartbeat, DateTime<Utc>)>> {
        self.list_heartbeats(None)
    }

    pub fn list_heartbeats(
        &self,
        workspace_id: Option<&str>,
    ) -> Result<HashMap<String, (ProbeHeartbeat, DateTime<Utc>)>> {
        let conn = self.lock_read_conn();
        let mut out = HashMap::new();
        let ws_filter = workspace_id.map(str::trim).filter(|s| !s.is_empty());
        let rows_vec: Vec<(String, String, String, String)> = if let Some(ws) = ws_filter {
            let mut stmt = conn.prepare_cached(
                "SELECT node_id, payload, updated_at, workspace_id
                 FROM probe_heartbeats
                 WHERE workspace_id = ?1",
            )?;
            let mapped = stmt.query_map(params![ws], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?;
            mapped.flatten().collect()
        } else {
            let mut stmt = conn.prepare_cached(
                "SELECT node_id, payload, updated_at, workspace_id
                 FROM probe_heartbeats",
            )?;
            let mapped = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?;
            mapped.flatten().collect()
        };
        for (id, payload, updated_at, ws_col) in rows_vec {
            if let Ok(mut hb) = serde_json::from_str::<ProbeHeartbeat>(&payload) {
                if hb.workspace_id.is_none() {
                    hb.workspace_id = Some(ws_col);
                }
                out.insert(id, (hb, parse_utc_ts(&updated_at)));
            }
        }
        Ok(out)
    }

    pub fn insert_metric_point(&self, pt: &MetricPoint) -> Result<()> {
        let conn = self.lock_conn();
        let ts = format_utc_ts(pt.ts);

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
        Ok(())
    }

    /// Periodic retention pruning executed outside per-row write hot paths.
    pub fn prune_expired(&self, now: DateTime<Utc>) -> Result<(usize, usize)> {
        let conn = self.lock_conn();
        let cutoff = format_utc_ts(now - Duration::days(self.retention_days));
        let now_str = format_utc_ts(now);
        let deleted_logs =
            conn.execute("DELETE FROM stream_logs WHERE ts < ?1", params![cutoff])?;
        let deleted_metrics =
            conn.execute("DELETE FROM metrics_history WHERE ts < ?1", params![cutoff])?;
        let _ = conn.execute(
            "DELETE FROM oauth_login_states WHERE expires_at < ?1",
            params![now_str],
        );
        let _ = conn.execute(
            "DELETE FROM user_sessions WHERE expires_at < ?1",
            params![now_str],
        );
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        Ok((deleted_logs, deleted_metrics))
    }

    pub fn recent_metrics(&self, limit: usize) -> Result<Vec<MetricPoint>> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT ts, node_id, cpu_user_pct, cpu_steal_pct, mem_used_mib, mem_total_mib,
                    root_disk_pct, active_streams, dropped_events, rss_kib
             FROM metrics_history
             ORDER BY ts DESC, id DESC
             LIMIT ?1",
        )?;
        let mut rows = stmt
            .query_map(params![clamp_store_limit(limit)], |r| {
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

        let (_pruned_logs, pruned_metrics) = store.prune_expired(now).unwrap();
        assert_eq!(pruned_metrics, 1);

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
                    message: format!("upstream 100%_retry failed with {secret_token}"),
                }],
            })
            .unwrap();

        // Source prefix matching (`probe` matches `probe:edge-1`), case-insensitive + LIKE wildcard escape
        let logs = store
            .query_logs(
                &LogQuery {
                    source: Some("PROBE".into()),
                    node_id: Some("edge-1".into()),
                    only_errors: true,
                    keyword: Some("100%_retry".into()),
                    ..LogQuery::default()
                },
                100,
            )
            .unwrap();
        assert_eq!(logs.total_matched, 1);
        assert!(!logs.entries[0].message.contains(&secret_token));
        assert!(logs.entries[0].message.contains("[REDACTED_TOKEN]"));

        // Escaped LIKE: `%` and `_` are NOT wildcards
        let non_matching = store
            .query_logs(
                &LogQuery {
                    keyword: Some("100Xretry".into()),
                    ..LogQuery::default()
                },
                100,
            )
            .unwrap();
        assert_eq!(non_matching.total_matched, 0);

        // Pulses store local node_id and are searchable by req_id
        store
            .insert_stream_event(
                &StreamEvent {
                    ts: now,
                    req_id: "req-pulse-42".into(),
                    source: "ai_pipe:nmem".into(),
                    endpoint_id: Some("nmem-local".into()),
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Ok,
                    status: Some(200),
                    err_class: ErrorClass::None,
                    ttft_ms: Some(5),
                    total_ms: Some(10),
                    bytes: Some(64),
                    redacted_summary: "POST /mcp/nmem/ro -> 200".into(),
                },
                Some("hub-local"),
            )
            .unwrap();
        let pulse_hit = store
            .query_logs(
                &LogQuery {
                    source: Some("ai_pipe".into()),
                    node_id: Some("hub-local".into()),
                    keyword: Some("req-pulse-42".into()),
                    ..LogQuery::default()
                },
                100,
            )
            .unwrap();
        assert_eq!(pulse_hit.total_matched, 1);
        assert_eq!(pulse_hit.entries[0].node_id.as_deref(), Some("hub-local"));

        // Config snapshot stack prevents infinite A <-> B rollback ping-pong
        store
            .record_config_snapshot("sha-a", "startup", None, "boot", "version: 1")
            .unwrap();
        assert!(
            store
                .latest_previous_config_yaml("sha-a")
                .unwrap()
                .is_none()
        );
        store
            .record_config_snapshot("sha-b", "apply_plan", Some("plan_1"), "v2", "version: 2")
            .unwrap();
        assert_eq!(
            store
                .latest_previous_config_yaml("sha-b")
                .unwrap()
                .map(|(s, _)| s),
            Some("sha-a".to_string())
        );
        store
            .record_config_snapshot("sha-a", "rollback", None, "rb", "version: 1")
            .unwrap();
        assert!(
            store
                .latest_previous_config_yaml("sha-a")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn insert_pulses_batch_and_nocase_source_boundaries_and_loose_scan_work() {
        let tmp = tempfile::tempdir().unwrap();
        let store = KernelStore::open(&tmp.path().join("data"), None, 7).unwrap();
        let now = Utc::now();
        let secret = ["sk", "-", "batchsecretvalue1234567890"].concat();

        let make_ev = |idx: i64, source: &str, is_err: bool, msg: String| {
            (
                StreamEvent {
                    ts: now + Duration::milliseconds(idx),
                    req_id: format!("req-batch-{idx}"),
                    source: source.to_string(),
                    endpoint_id: Some("ep-1".to_string()),
                    kind: StreamKind::GatewayPulse,
                    severity: if is_err { Severity::Warn } else { Severity::Ok },
                    status: Some(if is_err { 403 } else { 200 }),
                    err_class: if is_err {
                        ErrorClass::PolicyBlocked
                    } else {
                        ErrorClass::None
                    },
                    ttft_ms: Some(1),
                    total_ms: Some(2),
                    bytes: Some(64),
                    redacted_summary: msg,
                },
                Some("hub-1".to_string()),
            )
        };

        let batch = vec![
            make_ev(1, "ai_pipe", true, format!("exact source secret={secret}")),
            make_ev(
                2,
                "AI_PIPE:nmem",
                true,
                "prefix match uppercase".to_string(),
            ),
            make_ev(3, "ai_pipe:models", false, "ok pulse".to_string()),
            make_ev(
                4,
                "ai_pipe2:other",
                true,
                "must not match ai_pipe".to_string(),
            ),
            make_ev(
                5,
                "ai_pipe_extra",
                true,
                "must not match ai_pipe".to_string(),
            ),
            make_ev(
                6,
                "100%_src:sub",
                true,
                "literal wildcard chars".to_string(),
            ),
            make_ev(
                7,
                "100XXsrc:sub",
                true,
                "must not match 100%_src".to_string(),
            ),
        ];

        assert_eq!(store.insert_pulses_batch(&[]).unwrap(), 0);
        assert_eq!(store.insert_pulses_batch(&batch).unwrap(), 7);

        let res = store
            .query_logs(
                &LogQuery {
                    source: Some("ai_pipe".to_string()),
                    only_errors: true,
                    limit: 50,
                    ..LogQuery::default()
                },
                100,
            )
            .unwrap();
        assert_eq!(res.total_matched, 2);
        assert_eq!(res.entries.len(), 2);
        assert!(res.entries.iter().all(|e| !e.message.contains(&secret)));
        assert_eq!(res.available_sources.len(), 7);

        let lit_res = store
            .query_logs(
                &LogQuery {
                    source: Some("100%_src".to_string()),
                    only_errors: true,
                    limit: 50,
                    ..LogQuery::default()
                },
                100,
            )
            .unwrap();
        assert_eq!(lit_res.total_matched, 1);
        assert_eq!(lit_res.entries[0].source, "100%_src:sub");

        // Verify zero-alloc stack timestamp formatter matches chrono RFC-3339 millis bit-for-bit.
        let mut ts_buf = [0u8; 24];
        assert_eq!(
            format_utc_ts_cow(now, &mut ts_buf).as_ref(),
            format_utc_ts(now)
        );

        // Verify SQLite uses the partial `idx_stream_logs_err_ts` index (zero temp B-tree)
        // for only_errors + source queries.
        let read_conn = store.lock_read_conn();
        let plan_lines: Vec<String> = read_conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT id FROM stream_logs INDEXED BY idx_stream_logs_err_ts
                 WHERE (source COLLATE NOCASE = ?1 OR (source COLLATE NOCASE >= ?2 AND source COLLATE NOCASE < ?3))
                   AND is_error = 1
                 ORDER BY ts DESC, id DESC
                 LIMIT 200",
            )
            .unwrap()
            .query_map(params!["ai_pipe", "ai_pipe:", "ai_pipe;"], |r| {
                r.get::<_, String>(3)
            })
            .unwrap()
            .filter_map(std::result::Result::ok)
            .collect();
        let plan_joined = plan_lines.join(" | ");
        assert!(
            plan_joined.contains("idx_stream_logs_err_ts") && !plan_joined.contains("TEMP B-TREE"),
            "expected ordered idx_stream_logs_err_ts without temp B-tree, got: {plan_joined}"
        );
    }

    #[test]
    fn v020_sqlite_database_upgrades_additively_with_workspace_isolation() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("legacy-v020");
        ensure_dir_0700(&data_dir).unwrap();
        let db_path = data_dir.join("cardo.db");

        // Create a pre-v0.3.0 schema lacking `workspace_id` and all 8 multi-tenant tables.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE probe_heartbeats (
                     node_id TEXT PRIMARY KEY,
                     payload TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE TABLE metrics_history (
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
                 CREATE TABLE stream_logs (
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
                 CREATE TABLE config_snapshots (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     created_at TEXT NOT NULL,
                     sha256 TEXT NOT NULL,
                     action TEXT NOT NULL,
                     plan_id TEXT,
                     summary TEXT NOT NULL,
                     yaml_content TEXT NOT NULL
                 );",
            )
            .unwrap();
            let now_str = format_utc_ts(Utc::now());
            conn.execute(
                "INSERT INTO stream_logs
                 (ts, req_id, source, node_id, service, kind, severity, status, err_class, message)
                 VALUES (?1, 'req-legacy-1', 'ai_pipe:legacy', 'hub-1', 'ep-1', 'gateway_pulse', 'ok', 200, 'none', 'legacy v0.2.0 log')",
                params![now_str],
            )
            .unwrap();
            let hb = ProbeHeartbeat {
                node_id: "legacy-node".to_string(),
                hostname: "legacy-node".to_string(),
                role: "relay".to_string(),
                tailscale_ip: Some("100.64.0.55".to_string()),
                cpu_cores: 2,
                cpu_user_pct: 3.0,
                cpu_system_pct: 1.0,
                cpu_steal_pct: 0.0,
                mem_used_mib: 100,
                mem_total_mib: 512,
                mem_avail_mib: 412,
                load_1m: 0.1,
                uptime_secs: 600,
                rss_kib: Some(4096),
                disks: Vec::new(),
                services: Vec::new(),
                timestamp: Utc::now(),
                workspace_id: None,
            };
            conn.execute(
                "INSERT INTO probe_heartbeats (node_id, payload, updated_at) VALUES (?1, ?2, ?3)",
                params![hb.node_id, serde_json::to_string(&hb).unwrap(), now_str],
            )
            .unwrap();
        }

        // Open with v0.3.0 KernelStore: must migrate cleanly without losing rows.
        let store = KernelStore::open(&data_dir, None, 7).unwrap();
        let default_logs = store
            .query_logs(
                &LogQuery {
                    workspace_id: Some("default".to_string()),
                    ..LogQuery::default()
                },
                50,
            )
            .unwrap();
        assert_eq!(default_logs.total_matched, 1);
        assert_eq!(default_logs.entries[0].message, "legacy v0.2.0 log");
        assert_eq!(
            default_logs.entries[0].workspace_id.as_deref(),
            Some("default")
        );

        // Tenant workspace query MUST NOT see legacy default rows.
        let tenant_logs = store
            .query_logs(
                &LogQuery {
                    workspace_id: Some("ws_isolated".to_string()),
                    ..LogQuery::default()
                },
                50,
            )
            .unwrap();
        assert_eq!(tenant_logs.total_matched, 0);
        assert!(tenant_logs.available_sources.is_empty());

        // Legacy heartbeat defaults to 'default' workspace and is invisible to other workspaces.
        assert_eq!(store.list_heartbeats(Some("default")).unwrap().len(), 1);
        assert!(
            store
                .list_heartbeats(Some("ws_isolated"))
                .unwrap()
                .is_empty()
        );

        // Tenant pulse insert stays isolated to its workspace.
        store
            .insert_pulse(
                &StreamEvent {
                    ts: Utc::now(),
                    req_id: "req-ws-1".to_string(),
                    source: "ai_pipe:ws".to_string(),
                    endpoint_id: Some("ws-ep".to_string()),
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Ok,
                    status: Some(200),
                    err_class: ErrorClass::None,
                    ttft_ms: Some(1),
                    total_ms: Some(2),
                    bytes: Some(32),
                    redacted_summary: "tenant scoped event".to_string(),
                },
                Some("hub-1"),
                Some("ws_isolated"),
            )
            .unwrap();
        let tenant_logs_after = store
            .query_logs(
                &LogQuery {
                    workspace_id: Some("ws_isolated".to_string()),
                    ..LogQuery::default()
                },
                50,
            )
            .unwrap();
        assert_eq!(tenant_logs_after.total_matched, 1);
        assert_eq!(tenant_logs_after.available_sources, vec!["ai_pipe:ws"]);
        let default_logs_after = store
            .query_logs(
                &LogQuery {
                    workspace_id: Some("default".to_string()),
                    ..LogQuery::default()
                },
                50,
            )
            .unwrap();
        assert_eq!(default_logs_after.total_matched, 1);
    }

    #[test]
    fn query_logs_clamps_extreme_sqlite_limit_bounds_without_overflow() {
        let dir = tempfile::tempdir().unwrap();
        let store = KernelStore::open(dir.path(), None, 7).unwrap();

        for i in 0..3u64 {
            store
                .insert_pulse(
                    &StreamEvent {
                        ts: Utc::now(),
                        req_id: format!("req-limit-{i}"),
                        source: "kernel:limit".to_string(),
                        endpoint_id: Some("ep-limit".to_string()),
                        kind: StreamKind::GatewayPulse,
                        severity: Severity::Ok,
                        status: Some(200),
                        err_class: ErrorClass::None,
                        ttft_ms: Some(1),
                        total_ms: Some(2),
                        bytes: Some(16),
                        redacted_summary: format!("limit boundary event {i}"),
                    },
                    Some("hub-1"),
                    Some("default"),
                )
                .unwrap();
        }

        for &(query_limit, max_limit) in &[
            (0usize, 0usize),
            (0usize, 50usize),
            (1usize, 1usize),
            (usize::MAX, 50usize),
            (50usize, usize::MAX),
            (i64::MAX as usize, usize::MAX),
            (usize::MAX, usize::MAX),
        ] {
            let resp = store
                .query_logs(
                    &LogQuery {
                        limit: query_limit,
                        ..LogQuery::default()
                    },
                    max_limit,
                )
                .unwrap();
            assert_eq!(resp.total_matched, 3);
            assert!(resp.entries.len() <= 3);
        }
    }
}
