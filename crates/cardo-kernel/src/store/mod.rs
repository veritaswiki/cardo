//! Yin-plane SQLite WAL persistence store for Cardo:
//! - Strict `0700` data directory and `0600` SQLite file permissions
//! - Multi-tenant users, OAuth identities, workspaces, RBAC members, invites, sessions, and scoped PATs
//! - Edge probe heartbeats (survives restarts, workspace-scoped)
//! - 7-day rolling metric history
//! - Unified redacted stream logs & gateway pulses (workspace-scoped)
//! - Declarative configuration audit snapshots

mod events;
mod tenants;
#[cfg(test)]
mod tests;

pub use tenants::{
    ActiveApiTokenRow, OAuthLoginStateRow, OAuthUpsertParams, RegisterUserParams,
    SessionAuthRecord, TenantStoreError, UserRow, WorkspaceRow,
};

pub const DEFAULT_WORKSPACE_ID: &str = "default";
/// Hard upper bound on SQLite `LIMIT` clauses to prevent `usize::MAX as i64 == -1`
/// (which SQLite interprets as unlimited rows) and unbounded read amplification.
pub const MAX_STORE_QUERY_LIMIT: usize = 5_000;

pub(super) fn clamp_store_limit(limit: usize) -> i64 {
    limit.clamp(1, MAX_STORE_QUERY_LIMIT) as i64
}

use anyhow::{Context, Result};
use cardo_core::crypto::{ensure_dir_0700, set_file_0600};
use cardo_core::model::ProbeHeartbeat;
use chrono::{DateTime, Datelike, Duration, SecondsFormat, Timelike, Utc};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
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

pub(super) fn normalize_workspace_id(ws: Option<&str>) -> &str {
    ws.map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_WORKSPACE_ID)
}

pub(super) fn format_utc_ts(ts: DateTime<Utc>) -> String {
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
pub(super) fn format_utc_ts_cow<'a>(ts: DateTime<Utc>, buf: &'a mut [u8; 24]) -> Cow<'a, str> {
    match format_utc_ts_buf(ts, buf) {
        Some(s) => Cow::Borrowed(s),
        None => Cow::Owned(format_utc_ts(ts)),
    }
}

pub(super) fn parse_utc_ts(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

pub(super) fn escape_like_pattern(raw: &str) -> String {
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
}
