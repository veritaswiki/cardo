mod codec;
mod events;
#[cfg(test)]
mod hardening_tests;
mod schema;
mod telemetry;
mod tenants;
#[cfg(test)]
mod tests;

pub use tenants::{
    ActiveOperatorTokenRow, OAuthLoginStateRow, OAuthUpsertParams, RegisterUserParams,
    SessionAuthRecord, TenantStoreError, UserRow,
};

pub(super) use codec::{
    clamp_store_limit, escape_like_pattern, format_utc_ts, format_utc_ts_cow,
    normalize_workspace_id, parse_utc_ts,
};

pub const DEFAULT_WORKSPACE_ID: &str = "default";
pub const MAX_STORE_QUERY_LIMIT: usize = 5_000;

use anyhow::{Context, Result};
use cardo_core::crypto::{ensure_dir_0700, set_file_0600};
#[cfg(test)]
use cardo_core::model::ProbeHeartbeat;
#[cfg(test)]
use chrono::Duration;
use chrono::{DateTime, Utc};
use rusqlite::Connection;
#[cfg(test)]
use rusqlite::params;
use serde::{Deserialize, Serialize};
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
    read_conn: Mutex<Connection>,
    conn: Mutex<Connection>,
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

        set_file_0600(&db_path)?;
        schema::init_schema_and_migrations(&conn)?;
        let read_conn = schema::open_read_connection(&db_path)?;
        schema::harden_sidecar_permissions(&db_path)?;

        let effective_retention = if retention_days == 0 {
            DEFAULT_RETENTION_DAYS
        } else {
            i64::from(retention_days)
        };

        Ok(Self {
            db_path,
            retention_days: effective_retention,
            read_conn: Mutex::new(read_conn),
            conn: Mutex::new(conn),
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
}
