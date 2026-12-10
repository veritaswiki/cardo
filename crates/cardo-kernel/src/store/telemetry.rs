use super::{
    KernelStore, MetricPoint, clamp_store_limit, format_utc_ts, normalize_workspace_id,
    parse_utc_ts,
};
use anyhow::{Context, Result};
use cardo_core::model::ProbeHeartbeat;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{TransactionBehavior, params};
use std::collections::HashMap;

impl KernelStore {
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

    pub fn prune_expired(&self, now: DateTime<Utc>) -> Result<(usize, usize)> {
        let mut conn = self.lock_conn();
        let cutoff = format_utc_ts(now - Duration::days(self.retention_days));
        let now_str = format_utc_ts(now);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let deleted_logs = tx.execute("DELETE FROM stream_logs WHERE ts < ?1", params![cutoff])?;
        let deleted_metrics =
            tx.execute("DELETE FROM metrics_history WHERE ts < ?1", params![cutoff])?;
        tx.execute(
            "DELETE FROM oauth_login_states WHERE expires_at < ?1",
            params![now_str],
        )?;
        tx.execute(
            "DELETE FROM user_sessions WHERE expires_at < ?1",
            params![now_str],
        )?;
        tx.commit()?;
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
