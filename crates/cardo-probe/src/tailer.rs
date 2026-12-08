use anyhow::{Result, bail};
use cardo_core::exec::run_cmd;
use cardo_core::model::{ProbeLogRecord, Severity};
use cardo_core::redact::redact_text;
use cardo_core::telemetry::is_valid_unit_name;
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};

const MAX_TAIL_BYTES_PER_TICK: usize = 64 * 1024;
const MAX_LINES_PER_FILE_PER_TICK: usize = 200;
const MAX_STAGED_LOG_RECORDS: usize = 1_000;
const MAX_LOG_LINE_BYTES: usize = 4096;
const TRUNCATED_SUFFIX: &str = "...[truncated]";

#[derive(Debug, Clone)]
pub struct LogFileSpec {
    pub service: String,
    pub path: PathBuf,
}

impl LogFileSpec {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("empty --log-file entry");
        }
        if let Some((svc, path_str)) = trimmed.split_once(':')
            && !svc.is_empty()
            && !svc.contains('/')
            && !path_str.is_empty()
        {
            return Ok(Self {
                service: svc.trim().to_string(),
                path: PathBuf::from(path_str.trim()),
            });
        }
        let path = PathBuf::from(trimmed);
        let service = path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("file")
            .to_string();
        Ok(Self { service, path })
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct FileCursor {
    offset: u64,
    inode: Option<u64>,
}

#[derive(Debug, Default)]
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
            if let Ok((lines, next_cursor)) =
                self.read_new_lines_staged(&spec.path, max_lines).await
            {
                file_cursors.insert(spec.path.clone(), next_cursor);
                for line in lines {
                    let clean = redact_text(&line);
                    let severity = Severity::infer_from_log_line(&clean);
                    let message = truncate_log_message(&clean, MAX_LOG_LINE_BYTES);
                    records.push(ProbeLogRecord {
                        ts: Utc::now(),
                        service: spec.service.clone(),
                        severity,
                        message,
                    });
                }
            }
        }

        let remaining = MAX_STAGED_LOG_RECORDS.saturating_sub(records.len());
        let (unit_records, next_journal_ts) =
            self.poll_systemd_units_staged(units, remaining).await;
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

    async fn read_new_lines_staged(
        &self,
        path: &Path,
        max_lines: usize,
    ) -> Result<(Vec<String>, FileCursor)> {
        let meta = tokio::fs::symlink_metadata(path).await?;
        if !meta.file_type().is_file() {
            bail!("refusing to tail non-regular file");
        }
        let file_len = meta.len();
        #[cfg(unix)]
        let inode = {
            use std::os::unix::fs::MetadataExt;
            Some(meta.ino())
        };
        #[cfg(not(unix))]
        let inode = None;

        let mut cursor = self.cursors.get(path).copied().unwrap_or_default();
        if cursor.inode != inode || file_len < cursor.offset {
            cursor.offset = 0;
            cursor.inode = inode;
        }
        if file_len == cursor.offset || max_lines == 0 {
            return Ok((Vec::new(), cursor));
        }

        let to_read = file_len
            .saturating_sub(cursor.offset)
            .min(MAX_TAIL_BYTES_PER_TICK as u64) as usize;
        let mut file = File::open(path).await?;
        let fmeta = file.metadata().await?;
        if !fmeta.is_file() {
            bail!("opened log target is not a regular file");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fmeta.ino() != meta.ino() {
                bail!("log target inode changed during open");
            }
        }
        file.seek(SeekFrom::Start(cursor.offset)).await?;
        let mut buf = vec![0u8; to_read];
        let mut total_read = 0usize;
        while total_read < to_read {
            let Some(dst) = buf.get_mut(total_read..) else {
                break;
            };
            let n = file.read(dst).await?;
            if n == 0 {
                break;
            }
            total_read += n;
        }
        buf.truncate(total_read);

        let mut lines = Vec::new();
        let mut pos = 0usize;
        let mut consumed = 0usize;
        while pos < buf.len() && lines.len() < max_lines {
            let Some(remaining) = buf.get(pos..) else {
                break;
            };
            let Some(rel_nl) = remaining.iter().position(|&b| b == b'\n') else {
                break;
            };
            let line_end = pos + rel_nl;
            let Some(raw_line) = buf.get(pos..line_end) else {
                break;
            };
            let line_str = String::from_utf8_lossy(raw_line);
            let trimmed = line_str.trim();
            if !trimmed.is_empty() {
                lines.push(trimmed.to_string());
            }
            pos = line_end + 1;
            consumed = pos;
        }

        if consumed == 0 && buf.len() == MAX_TAIL_BYTES_PER_TICK {
            let valid_len = utf8_floor_boundary(&buf);
            if let Some(prefix) = buf.get(..valid_len)
                && !prefix.is_empty()
            {
                let line_str = String::from_utf8_lossy(prefix);
                let trimmed = line_str.trim();
                if !trimmed.is_empty() {
                    lines.push(trimmed.to_string());
                }
                consumed = valid_len;
            }
        }

        cursor.offset = cursor.offset.saturating_add(consumed as u64);
        Ok((lines, cursor))
    }

    async fn poll_systemd_units_staged(
        &self,
        units: &[String],
        max_records: usize,
    ) -> (Vec<ProbeLogRecord>, Option<DateTime<Utc>>) {
        let mut records = Vec::new();
        if units.is_empty() || max_records == 0 {
            return (records, None);
        }
        let since_str = self
            .last_journal_ts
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
                let clean = redact_text(line);
                let severity = Severity::infer_from_log_line(&clean);
                let message = truncate_log_message(&clean, MAX_LOG_LINE_BYTES);
                records.push(ProbeLogRecord {
                    ts: Utc::now(),
                    service: unit.clone(),
                    severity,
                    message,
                });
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
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut idx = max_bytes.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn truncate_log_message(msg: &str, max_bytes: usize) -> String {
    if msg.len() <= max_bytes {
        return msg.to_string();
    }
    if max_bytes <= TRUNCATED_SUFFIX.len() {
        let cut = floor_char_boundary(msg, max_bytes);
        return msg.get(..cut).unwrap_or_default().to_string();
    }
    let prefix_budget = max_bytes.saturating_sub(TRUNCATED_SUFFIX.len());
    let cut = floor_char_boundary(msg, prefix_budget);
    let mut out = String::with_capacity(cut.saturating_add(TRUNCATED_SUFFIX.len()));
    out.push_str(msg.get(..cut).unwrap_or_default());
    out.push_str(TRUNCATED_SUFFIX);
    out
}

fn utf8_floor_boundary(buf: &[u8]) -> usize {
    match std::str::from_utf8(buf) {
        Ok(_) => buf.len(),
        Err(err) => {
            if err.error_len().is_none() {
                err.valid_up_to()
            } else {
                let mut end = buf.len();
                let mut back = 0usize;
                while end > 0
                    && back < 3
                    && buf
                        .get(end.saturating_sub(1))
                        .copied()
                        .is_some_and(|b| (b & 0b1100_0000) == 0b1000_0000)
                {
                    end -= 1;
                    back += 1;
                }
                if end > 0
                    && let Some(lead) = buf.get(end.saturating_sub(1)).copied()
                    && (lead & 0b1100_0000) == 0b1100_0000
                {
                    let expected_len = if lead & 0b1111_1000 == 0b1111_0000 {
                        4
                    } else if lead & 0b1111_0000 == 0b1110_0000 {
                        3
                    } else if lead & 0b1110_0000 == 0b1100_0000 {
                        2
                    } else {
                        1
                    };
                    if buf.len().saturating_sub(end.saturating_sub(1)) < expected_len {
                        end -= 1;
                    } else {
                        return buf.len();
                    }
                }
                if end == 0 { buf.len() } else { end }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[tokio::test]
    async fn incremental_tailer_redacts_secrets_and_handles_rotation() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("sing-box.log");
        let leaked = ["sk", "-", "supersecretprobe1234567890"].concat();
        std::fs::write(
            &log_path,
            format!("INFO started\nWARN slow relay\nERROR auth failed key={leaked}\n"),
        )
        .unwrap();

        let specs = vec![LogFileSpec::parse(&format!("sing-box:{}", log_path.display())).unwrap()];
        let mut tailer = IncrementalLogTailer::new();

        let batch1 = tailer.poll_files(&specs).await;
        assert_eq!(batch1.len(), 3);
        assert_eq!(batch1[0].service, "sing-box");
        assert_eq!(batch1[0].severity, Severity::Ok);
        assert_eq!(batch1[1].severity, Severity::Warn);
        assert_eq!(batch1[2].severity, Severity::Critical);
        assert!(!batch1[2].message.contains(&leaked));
        assert!(batch1[2].message.contains("[REDACTED_TOKEN]"));

        assert!(tailer.poll_files(&specs).await.is_empty());

        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        writeln!(f, "FATAL crash detected").unwrap();
        let batch2 = tailer.poll_files(&specs).await;
        assert_eq!(batch2.len(), 1);
        assert_eq!(batch2[0].severity, Severity::Critical);

        std::fs::write(&log_path, "INFO rotated\n").unwrap();
        let batch3 = tailer.poll_files(&specs).await;
        assert_eq!(batch3.len(), 1);
        assert_eq!(batch3[0].message, "INFO rotated");
    }

    #[tokio::test]
    async fn incremental_tailer_burst_over_200_lines_and_utf8_64k_boundary_never_drops_or_splits() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("burst.log");

        let mut content = String::new();
        for i in 1..=350 {
            content.push_str(&format!("INFO burst-line-{i:04}\n"));
        }
        std::fs::write(&log_path, &content).unwrap();

        let specs = vec![LogFileSpec::parse(&format!("burst:{}", log_path.display())).unwrap()];
        let mut tailer = IncrementalLogTailer::new();

        let tick1 = tailer.poll_files(&specs).await;
        let tick2 = tailer.poll_files(&specs).await;
        let tick3 = tailer.poll_files(&specs).await;
        assert_eq!(tick1.len(), 200);
        assert_eq!(tick2.len(), 150);
        assert!(tick3.is_empty());

        let all_msgs: Vec<String> = tick1.into_iter().chain(tick2).map(|r| r.message).collect();
        assert_eq!(all_msgs.len(), 350);
        for (idx, msg) in all_msgs.iter().enumerate() {
            assert_eq!(msg, &format!("INFO burst-line-{:04}", idx + 1));
        }

        let utf8_path = tmp.path().join("utf8-boundary.log");
        let filler = "INFO ".to_string() + &"a".repeat(MAX_TAIL_BYTES_PER_TICK - 10) + "\n";
        let multi = "INFO 中文UTF8边界测试\n";
        std::fs::write(&utf8_path, format!("{filler}{multi}")).unwrap();

        let utf8_specs =
            vec![LogFileSpec::parse(&format!("utf8:{}", utf8_path.display())).unwrap()];
        let u1 = tailer.poll_files(&utf8_specs).await;
        let u2 = tailer.poll_files(&utf8_specs).await;
        let u3 = tailer.poll_files(&utf8_specs).await;
        let combined: Vec<String> = u1.into_iter().chain(u2).map(|r| r.message).collect();
        assert!(u3.is_empty());
        assert_eq!(combined.len(), 2);
        assert_eq!(combined[1], "INFO 中文UTF8边界测试");

        let long_path = tmp.path().join("unbounded-utf8.log");
        let prefix = "x".repeat(MAX_TAIL_BYTES_PER_TICK - 1);
        let tail_word = "界尾\n";
        std::fs::write(&long_path, format!("{prefix}{tail_word}")).unwrap();

        let long_specs =
            vec![LogFileSpec::parse(&format!("long:{}", long_path.display())).unwrap()];
        let l1 = tailer.poll_files(&long_specs).await;
        let l2 = tailer.poll_files(&long_specs).await;
        let l3 = tailer.poll_files(&long_specs).await;
        assert_eq!(l1.len(), 1);
        assert_eq!(l2.len(), 1);
        assert!(l3.is_empty());
        assert!(!l1[0].message.contains('\u{FFFD}'));
        assert_eq!(l2[0].message, "界尾");

        let emoji_path = tmp.path().join("unbounded-emoji.log");
        let emoji_prefix = "e".repeat(MAX_TAIL_BYTES_PER_TICK - 2);
        let emoji_tail = "🦀🚀\n";
        std::fs::write(&emoji_path, format!("{emoji_prefix}{emoji_tail}")).unwrap();

        let emoji_specs =
            vec![LogFileSpec::parse(&format!("emoji:{}", emoji_path.display())).unwrap()];
        let e1 = tailer.poll_files(&emoji_specs).await;
        let e2 = tailer.poll_files(&emoji_specs).await;
        let e3 = tailer.poll_files(&emoji_specs).await;
        assert_eq!(e1.len(), 1);
        assert_eq!(e2.len(), 1);
        assert!(e3.is_empty());
        assert!(!e1[0].message.contains('\u{FFFD}'));
        assert_eq!(e2[0].message, "🦀🚀");
    }

    #[tokio::test]
    async fn staged_poll_preserves_cursors_until_commit_and_retries_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("app.log");
        std::fs::write(&log_path, "INFO line-1\nWARN line-2\n").unwrap();

        let specs = vec![LogFileSpec::parse(&format!("app:{}", log_path.display())).unwrap()];
        let mut tailer = IncrementalLogTailer::new();

        let stage1 = tailer.poll_staged(&specs, &[]).await;
        assert_eq!(stage1.records.len(), 2);
        assert_eq!(stage1.records[0].message, "INFO line-1");
        assert_eq!(stage1.records[1].message, "WARN line-2");
        drop(stage1);

        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        writeln!(f, "ERROR line-3").unwrap();

        let (records2, receipt2) = tailer.poll_staged(&specs, &[]).await.into_parts();
        assert_eq!(records2.len(), 3);
        assert_eq!(records2[0].message, "INFO line-1");
        assert_eq!(records2[1].message, "WARN line-2");
        assert_eq!(records2[2].message, "ERROR line-3");

        tailer.commit_stage(receipt2);

        let stage3 = tailer.poll_staged(&specs, &[]).await;
        assert!(stage3.records.is_empty());
    }

    #[tokio::test]
    async fn staged_poll_respects_max_staged_records_without_dropping_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let mut specs = Vec::new();
        for idx in 0..6 {
            let p = tmp.path().join(format!("svc-{idx}.log"));
            let mut body = String::new();
            for line_no in 0..200 {
                body.push_str(&format!("INFO svc-{idx}-line-{line_no:03}\n"));
            }
            std::fs::write(&p, body).unwrap();
            specs.push(LogFileSpec::parse(&format!("svc-{idx}:{}", p.display())).unwrap());
        }

        let mut tailer = IncrementalLogTailer::new();
        let (r1, rc1) = tailer.poll_staged(&specs, &[]).await.into_parts();
        assert_eq!(r1.len(), MAX_STAGED_LOG_RECORDS);
        tailer.commit_stage(rc1);

        let (r2, rc2) = tailer.poll_staged(&specs, &[]).await.into_parts();
        assert_eq!(r2.len(), 200);
        tailer.commit_stage(rc2);

        let (r3, _) = tailer.poll_staged(&specs, &[]).await.into_parts();
        assert!(r3.is_empty());
    }

    #[tokio::test]
    async fn poll_systemd_units_does_not_advance_timestamp_when_no_unit_succeeds() {
        let mut tailer = IncrementalLogTailer::new();
        assert!(tailer.last_journal_ts.is_none());

        let invalid_units = vec!["../invalid unit;rm".to_string()];
        let records = tailer.poll_systemd_units(&invalid_units).await;
        assert!(records.is_empty());
        assert!(tailer.last_journal_ts.is_none());
    }

    #[tokio::test]
    async fn inode_replacement_resets_cursor_even_when_new_file_is_larger() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("rotated.log");
        let rotated_away = tmp.path().join("rotated.log.1");
        std::fs::write(&log_path, "INFO old-1\n").unwrap();

        let specs = vec![LogFileSpec::parse(&format!("rot:{}", log_path.display())).unwrap()];
        let mut tailer = IncrementalLogTailer::new();
        let b1 = tailer.poll_files(&specs).await;
        assert_eq!(b1.len(), 1);
        assert_eq!(b1[0].message, "INFO old-1");

        std::fs::rename(&log_path, &rotated_away).unwrap();
        std::fs::write(
            &log_path,
            "INFO post-rotation-line-one\nINFO post-rotation-line-two\n",
        )
        .unwrap();

        let b2 = tailer.poll_files(&specs).await;
        assert_eq!(b2.len(), 2);
        assert_eq!(b2[0].message, "INFO post-rotation-line-one");
        assert_eq!(b2[1].message, "INFO post-rotation-line-two");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn poll_files_rejects_symlink_targets() {
        let tmp = tempfile::tempdir().unwrap();
        let secret_target = tmp.path().join("secret.log");
        let symlink_path = tmp.path().join("alias.log");
        std::fs::write(&secret_target, "ERROR sensitive-target-content\n").unwrap();
        std::os::unix::fs::symlink(&secret_target, &symlink_path).unwrap();

        let specs = vec![LogFileSpec::parse(&format!("sym:{}", symlink_path.display())).unwrap()];
        let mut tailer = IncrementalLogTailer::new();
        let records = tailer.poll_files(&specs).await;
        assert!(records.is_empty());
    }

    #[tokio::test]
    async fn oversized_multibyte_log_line_is_truncated_safely() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("oversized.log");
        let body = format!("WARN {}\n", "汉🦀".repeat(1200));
        assert!(body.len() > MAX_LOG_LINE_BYTES);
        std::fs::write(&log_path, body).unwrap();

        let specs = vec![LogFileSpec::parse(&format!("over:{}", log_path.display())).unwrap()];
        let mut tailer = IncrementalLogTailer::new();
        let records = tailer.poll_files(&specs).await;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].severity, Severity::Warn);
        assert!(records[0].message.len() <= MAX_LOG_LINE_BYTES);
        assert!(records[0].message.ends_with(TRUNCATED_SUFFIX));
        assert!(std::str::from_utf8(records[0].message.as_bytes()).is_ok());

        assert_eq!(truncate_log_message("short", 16), "short");
        let tiny = truncate_log_message("中文日志消息", 5);
        assert!(tiny.len() <= 5);
        assert_eq!(tiny, "中");
    }
}
