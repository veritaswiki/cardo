use crate::bounded::{MAX_LOG_LINE_BYTES, build_redacted_log_record};
use cardo_core::exec::run_cmd;
use cardo_core::model::ProbeLogRecord;
use cardo_core::telemetry::is_valid_unit_name;
use chrono::{DateTime, Utc};

pub(super) async fn poll_systemd_units_staged(
    last_journal_ts: Option<DateTime<Utc>>,
    units: &[String],
    max_records: usize,
) -> (Vec<ProbeLogRecord>, Option<DateTime<Utc>>) {
    let mut records = Vec::new();
    if units.is_empty() || max_records == 0 {
        return (records, None);
    }
    let since_str = last_journal_ts
        .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| "5 minutes ago".to_string());
    let poll_started_at = Utc::now();
    let mut any_succeeded = false;
    let mut truncated = false;

    for unit in units {
        if !is_valid_unit_name(unit) {
            continue;
        }
        let args = [
            "-u",
            unit.as_str(),
            "--since",
            since_str.as_str(),
            "-n",
            "50",
            "--no-pager",
            "-o",
            "cat",
        ];
        let Ok(out) = run_cmd("journalctl", &args, None, 3).await else {
            continue;
        };
        if out.status_code != 0 {
            continue;
        }
        any_succeeded = true;
        for line in out.stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if records.len() >= max_records {
                truncated = true;
                break;
            }
            records.push(build_redacted_log_record(unit, line, MAX_LOG_LINE_BYTES));
        }
        if truncated {
            break;
        }
    }

    let next_ts = if any_succeeded && !truncated {
        Some(poll_started_at)
    } else {
        None
    };
    (records, next_ts)
}
