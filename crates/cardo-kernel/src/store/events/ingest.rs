use super::super::{KernelStore, format_utc_ts, format_utc_ts_cow, normalize_workspace_id};
use super::INSERT_STREAM_LOG_SQL;
use anyhow::Result;
use cardo_core::model::{ErrorClass, LogEntry, ProbeLogBatch, StreamEvent, StreamKind};
use cardo_core::redact::redact_text_cow;
use rusqlite::{Statement, TransactionBehavior, params};

fn execute_stream_event_insert(
    stmt: &mut Statement<'_>,
    ev: &StreamEvent,
    node_id: Option<&str>,
    workspace_id: &str,
    ts_buf: &mut [u8; 24],
) -> rusqlite::Result<usize> {
    let ts = format_utc_ts_cow(ev.ts, ts_buf);
    let clean_msg = redact_text_cow(&ev.redacted_summary);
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
        workspace_id,
    ])
}

impl KernelStore {
    pub fn insert_log_entry(&self, entry: &LogEntry) -> Result<i64> {
        let conn = self.lock_conn();
        let ts = format_utc_ts(entry.ts);
        let clean_msg = redact_text_cow(&entry.message);
        let ws_id = normalize_workspace_id(entry.workspace_id.as_deref());

        let mut stmt = conn.prepare_cached(INSERT_STREAM_LOG_SQL)?;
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
        Ok(conn.last_insert_rowid())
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
        let ws_id = normalize_workspace_id(workspace_id);

        let mut stmt = conn.prepare_cached(INSERT_STREAM_LOG_SQL)?;
        execute_stream_event_insert(&mut stmt, ev, node_id, ws_id, &mut ts_buf)?;
        Ok(conn.last_insert_rowid())
    }

    pub fn insert_pulses_batch(&self, events: &[(StreamEvent, Option<String>)]) -> Result<usize> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ws_id = normalize_workspace_id(None);
        let mut count = 0usize;
        let mut ts_buf = [0u8; 24];
        {
            let mut stmt = tx.prepare_cached(INSERT_STREAM_LOG_SQL)?;
            for (ev, node_id) in events {
                execute_stream_event_insert(&mut stmt, ev, node_id.as_deref(), ws_id, &mut ts_buf)?;
                count += 1;
            }
        }
        tx.commit()?;
        Ok(count)
    }

    pub fn insert_pulses_batch_for_node(
        &self,
        events: &[StreamEvent],
        node_id: Option<&str>,
    ) -> Result<usize> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ws_id = normalize_workspace_id(None);
        let mut count = 0usize;
        let mut ts_buf = [0u8; 24];
        {
            let mut stmt = tx.prepare_cached(INSERT_STREAM_LOG_SQL)?;
            for ev in events {
                execute_stream_event_insert(&mut stmt, ev, node_id, ws_id, &mut ts_buf)?;
                count += 1;
            }
        }
        tx.commit()?;
        Ok(count)
    }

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
            let mut stmt = tx.prepare_cached(INSERT_STREAM_LOG_SQL)?;
            for (ev, ws_opt) in events {
                let ws_id = normalize_workspace_id(ws_opt.as_deref());
                execute_stream_event_insert(&mut stmt, ev, node_id, ws_id, &mut ts_buf)?;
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
        if batch.records.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ws_id = normalize_workspace_id(workspace_id);
        let mut count = 0usize;
        {
            let mut stmt = tx.prepare_cached(INSERT_STREAM_LOG_SQL)?;
            let source = format!("probe:{}", batch.node_id);
            for rec in &batch.records {
                let clean = redact_text_cow(&rec.message);
                stmt.execute(params![
                    format_utc_ts(rec.ts),
                    Option::<&str>::None,
                    &source,
                    &batch.node_id,
                    &rec.service,
                    StreamKind::ProbeLog.as_str(),
                    rec.severity.as_str(),
                    Option::<i64>::None,
                    ErrorClass::None.as_str(),
                    Option::<i64>::None,
                    Option::<i64>::None,
                    Option::<i64>::None,
                    clean.as_ref(),
                    ws_id,
                ])?;
                count += 1;
            }
        }
        tx.commit()?;
        Ok(count)
    }
}
