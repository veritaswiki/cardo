use anyhow::{Context, Result};
use cardo_core::crypto::set_file_0600;
use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};

const SCHEMA_DDL: &str = "PRAGMA journal_mode = WAL;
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

     CREATE TABLE IF NOT EXISTS user_sessions (
         id TEXT PRIMARY KEY,
         token_hash TEXT NOT NULL UNIQUE,
         user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
         user_agent TEXT,
         expires_at TEXT NOT NULL,
         created_at TEXT NOT NULL,
         last_seen_at TEXT NOT NULL
     );
     CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id);
     CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions(expires_at);

     CREATE TABLE IF NOT EXISTS operator_tokens (
         id TEXT PRIMARY KEY,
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
     CREATE INDEX IF NOT EXISTS idx_operator_tokens_active
         ON operator_tokens(user_id)
         WHERE revoked_at IS NULL;

     CREATE TABLE IF NOT EXISTS oauth_login_states (
         state TEXT PRIMARY KEY,
         provider TEXT NOT NULL,
         pkce_verifier TEXT NOT NULL,
         redirect_to TEXT NOT NULL,
         expires_at TEXT NOT NULL
     );
     CREATE INDEX IF NOT EXISTS idx_oauth_login_states_expires
         ON oauth_login_states(expires_at);";

const INDEX_DDL: &str = "DROP INDEX IF EXISTS idx_stream_logs_err_source_ts;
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
         ON config_snapshots(workspace_id, id DESC);";

const READ_CONN_PRAGMAS: &str = "PRAGMA query_only = ON;
     PRAGMA temp_store = MEMORY;
     PRAGMA cache_size = -1000;
     PRAGMA mmap_size = 0;
     PRAGMA busy_timeout = 5000;";

pub(super) fn init_schema_and_migrations(conn: &Connection) -> Result<()> {
    conn.execute_batch(SCHEMA_DDL)
        .context("failed initializing Cardo SQLite schema")?;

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

    conn.execute_batch(INDEX_DDL)
        .context("failed creating Cardo stream_logs indexes")?;
    Ok(())
}

pub(super) fn open_read_connection(db_path: &Path) -> Result<Connection> {
    let read_conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| {
        format!(
            "failed opening read-only sqlite connection {}",
            db_path.display()
        )
    })?;
    read_conn
        .execute_batch(READ_CONN_PRAGMAS)
        .context("failed configuring read-only sqlite pragmas")?;
    Ok(read_conn)
}

pub(super) fn harden_sidecar_permissions(db_path: &Path) -> Result<()> {
    set_file_0600(db_path)?;
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = PathBuf::from(sidecar);
        if sidecar_path.exists() {
            let _ = set_file_0600(&sidecar_path);
        }
    }
    Ok(())
}
