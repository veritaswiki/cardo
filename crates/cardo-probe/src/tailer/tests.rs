use super::file_reader::extract_bounded_lines;
use super::systemd::poll_systemd_units_staged;
use super::{IncrementalLogTailer, LogFileSpec, MAX_STAGED_LOG_RECORDS};
use crate::bounded::{
    MAX_LOG_LINE_BYTES, MAX_TAIL_BYTES_PER_TICK, TRUNCATED_SUFFIX, truncate_log_message,
};
use cardo_core::model::Severity;
use std::io::Write;
use std::path::PathBuf;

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

    let utf8_specs = vec![LogFileSpec::parse(&format!("utf8:{}", utf8_path.display())).unwrap()];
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

    let long_specs = vec![LogFileSpec::parse(&format!("long:{}", long_path.display())).unwrap()];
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

    let emoji_specs = vec![LogFileSpec::parse(&format!("emoji:{}", emoji_path.display())).unwrap()];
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

    tailer.commit_stage(receipt2.clone());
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

    let invalid_units = vec![
        "../invalid unit;rm".to_string(),
        "--since=yesterday".to_string(),
        "-u".to_string(),
        "svc\0injected".to_string(),
    ];
    let records = tailer.poll_systemd_units(&invalid_units).await;
    assert!(records.is_empty());
    assert!(tailer.last_journal_ts.is_none());

    let (zero_records, zero_ts) =
        poll_systemd_units_staged(None, &["cardo.service".to_string()], 0).await;
    assert!(zero_records.is_empty());
    assert!(zero_ts.is_none());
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

#[test]
fn log_file_spec_parse_handles_malformed_and_whitespace_boundaries() {
    assert!(LogFileSpec::parse("").is_err());
    assert!(LogFileSpec::parse("   \t\n  ").is_err());

    let parsed = LogFileSpec::parse("  svc-a : /tmp/app.log  ").unwrap();
    assert_eq!(parsed.service, "svc-a");
    assert_eq!(parsed.path, PathBuf::from("/tmp/app.log"));

    let bare = LogFileSpec::parse("/var/log/nginx.log").unwrap();
    assert_eq!(bare.service, "nginx");
    assert_eq!(bare.path, PathBuf::from("/var/log/nginx.log"));

    let empty_svc = LogFileSpec::parse(" : /tmp/a.log").unwrap();
    assert!(!empty_svc.service.is_empty());
    assert_eq!(empty_svc.service, "a");

    let empty_path = LogFileSpec::parse("svc:   ").unwrap();
    assert!(!empty_path.service.is_empty());
    assert!(!empty_path.path.as_os_str().is_empty());

    let slash_svc = LogFileSpec::parse("a/b:/tmp/c.log").unwrap();
    assert_eq!(slash_svc.path, PathBuf::from("a/b:/tmp/c.log"));

    let root_only = LogFileSpec::parse("/").unwrap();
    assert_eq!(root_only.service, "file");
}

#[test]
fn extract_bounded_lines_handles_partial_crlf_blank_and_invalid_utf8_chunks() {
    assert_eq!(extract_bounded_lines(b"", 10), (Vec::new(), 0));
    assert_eq!(extract_bounded_lines(b"INFO ok\n", 0), (Vec::new(), 0));
    assert_eq!(
        extract_bounded_lines(b"partial without newline", 10),
        (Vec::new(), 0)
    );

    let (lines, consumed) = extract_bounded_lines(b"  \r\nINFO first\r\n\nWARN second\nrem", 10);
    assert_eq!(lines, vec!["INFO first", "WARN second"]);
    assert_eq!(consumed, b"  \r\nINFO first\r\n\nWARN second\n".len());

    let invalid_full = vec![0xFFu8; MAX_TAIL_BYTES_PER_TICK];
    let (inv_lines, inv_consumed) = extract_bounded_lines(&invalid_full, 10);
    assert_eq!(inv_lines.len(), 1);
    assert_eq!(inv_consumed, MAX_TAIL_BYTES_PER_TICK);
}

#[tokio::test]
async fn partial_line_waits_for_newline_and_missing_file_does_not_block_sibling() {
    let tmp = tempfile::tempdir().unwrap();
    let valid_path = tmp.path().join("valid.log");
    let missing_path = tmp.path().join("does-not-exist.log");
    std::fs::write(&valid_path, "INFO half").unwrap();

    let specs = vec![
        LogFileSpec::parse(&format!("missing:{}", missing_path.display())).unwrap(),
        LogFileSpec::parse(&format!("valid:{}", valid_path.display())).unwrap(),
    ];
    let mut tailer = IncrementalLogTailer::new();
    assert!(tailer.poll_files(&specs).await.is_empty());

    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&valid_path)
        .unwrap();
    writeln!(f, "-complete").unwrap();

    let completed = tailer.poll_files(&specs).await;
    assert_eq!(completed.len(), 1);
    assert_eq!(completed[0].service, "valid");
    assert_eq!(completed[0].message, "INFO half-complete");
}
