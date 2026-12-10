mod ingest;
mod query;
#[cfg(test)]
mod tests;

use super::{ConfigAuditRow, KernelStore, clamp_store_limit, format_utc_ts, parse_utc_ts};
use anyhow::Result;
use cardo_core::redact::redact_text;
use chrono::Utc;
use rusqlite::params;

const INSERT_STREAM_LOG_SQL: &str = "INSERT INTO stream_logs
     (ts, req_id, source, node_id, service, kind, severity, status,
      err_class, ttft_ms, total_ms, bytes, message, workspace_id)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)";

impl KernelStore {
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
