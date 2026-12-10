mod file_reader;
mod spec;
mod systemd;
#[cfg(test)]
mod tests;

pub use spec::LogFileSpec;

use crate::bounded::{MAX_LOG_LINE_BYTES, build_redacted_log_record};
use cardo_core::model::ProbeLogRecord;
use chrono::{DateTime, Utc};
use file_reader::{FileCursor, MAX_LINES_PER_FILE_PER_TICK, read_new_lines_staged};
use std::collections::HashMap;
use std::path::PathBuf;
use systemd::poll_systemd_units_staged;

const MAX_STAGED_LOG_RECORDS: usize = 1_000;

#[derive(Debug, Default, Clone)]
pub(crate) struct StageReceipt {
    file_cursors: HashMap<PathBuf, FileCursor>,
    next_journal_ts: Option<DateTime<Utc>>,
}

#[derive(Debug, Default)]
pub(crate) struct StagedLogBatch {
    pub(crate) records: Vec<ProbeLogRecord>,
    pub(crate) receipt: StageReceipt,
}

impl StagedLogBatch {
    pub(crate) fn into_parts(self) -> (Vec<ProbeLogRecord>, StageReceipt) {
        (self.records, self.receipt)
    }
}

#[derive(Debug, Default)]
pub struct IncrementalLogTailer {
    cursors: HashMap<PathBuf, FileCursor>,
    last_journal_ts: Option<DateTime<Utc>>,
}

impl IncrementalLogTailer {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) async fn poll_staged(
        &self,
        specs: &[LogFileSpec],
        units: &[String],
    ) -> StagedLogBatch {
        let mut records = Vec::new();
        let mut file_cursors = HashMap::new();

        for spec in specs {
            let remaining = MAX_STAGED_LOG_RECORDS.saturating_sub(records.len());
            if remaining == 0 {
                break;
            }
            let max_lines = MAX_LINES_PER_FILE_PER_TICK.min(remaining);
            let existing_cursor = self.cursors.get(&spec.path).copied();
            if let Ok((lines, next_cursor)) =
                read_new_lines_staged(existing_cursor, &spec.path, max_lines).await
            {
                file_cursors.insert(spec.path.clone(), next_cursor);
                for line in lines {
                    records.push(build_redacted_log_record(
                        &spec.service,
                        &line,
                        MAX_LOG_LINE_BYTES,
                    ));
                }
            }
        }

        let remaining = MAX_STAGED_LOG_RECORDS.saturating_sub(records.len());
        let (unit_records, next_journal_ts) =
            poll_systemd_units_staged(self.last_journal_ts, units, remaining).await;
        records.extend(unit_records);

        StagedLogBatch {
            records,
            receipt: StageReceipt {
                file_cursors,
                next_journal_ts,
            },
        }
    }

    pub(crate) fn commit_stage(&mut self, receipt: StageReceipt) {
        for (path, cursor) in receipt.file_cursors {
            self.cursors.insert(path, cursor);
        }
        if let Some(ts) = receipt.next_journal_ts {
            self.last_journal_ts = Some(ts);
        }
    }

    pub async fn poll_files(&mut self, specs: &[LogFileSpec]) -> Vec<ProbeLogRecord> {
        let (records, receipt) = self.poll_staged(specs, &[]).await.into_parts();
        self.commit_stage(receipt);
        records
    }

    pub async fn poll_systemd_units(&mut self, units: &[String]) -> Vec<ProbeLogRecord> {
        let (records, receipt) = self.poll_staged(&[], units).await.into_parts();
        self.commit_stage(receipt);
        records
    }
}
