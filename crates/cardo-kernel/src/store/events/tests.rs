use super::super::{KernelStore, MAX_STORE_QUERY_LIMIT};
use cardo_core::model::{
    ErrorClass, LogEntry, LogQuery, ProbeLogBatch, ProbeLogRecord, Severity, StreamEvent,
    StreamKind,
};
use chrono::{DateTime, Duration, Utc};
use std::sync::Arc;
use std::thread;

fn open_test_store() -> (tempfile::TempDir, KernelStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = KernelStore::open(dir.path(), None, 7).unwrap();
    (dir, store)
}

#[allow(clippy::too_many_arguments)]
fn make_pulse(
    ts: DateTime<Utc>,
    req_id: &str,
    source: &str,
    kind: StreamKind,
    severity: Severity,
    status: Option<u16>,
    err_class: ErrorClass,
    summary: &str,
) -> StreamEvent {
    StreamEvent {
        ts,
        req_id: req_id.to_string(),
        source: source.to_string(),
        endpoint_id: Some("ep-1".to_string()),
        kind,
        severity,
        status,
        err_class,
        ttft_ms: Some(4),
        total_ms: Some(12),
        bytes: Some(128),
        redacted_summary: summary.to_string(),
    }
}

fn make_log_entry(
    ts: DateTime<Utc>,
    source: &str,
    message: &str,
    workspace_id: Option<&str>,
) -> LogEntry {
    LogEntry {
        id: None,
        ts,
        req_id: Some("req-log-1".to_string()),
        source: source.to_string(),
        node_id: Some("hub-1".to_string()),
        service: Some("svc-1".to_string()),
        kind: StreamKind::GatewayPulse,
        severity: Severity::Ok,
        status: Some(200),
        err_class: ErrorClass::None,
        ttft_ms: Some(2),
        total_ms: Some(8),
        bytes: Some(64),
        message: message.to_string(),
        workspace_id: workspace_id.map(str::to_string),
    }
}

#[test]
fn empty_batches_return_zero_and_insert_nothing() {
    let (_dir, store) = open_test_store();
    let empty_probe = ProbeLogBatch {
        node_id: "edge-empty".to_string(),
        sent_at: Utc::now(),
        records: Vec::new(),
    };

    assert_eq!(store.insert_pulses_batch(&[]).unwrap(), 0);
    assert_eq!(
        store
            .insert_pulses_batch_for_node(&[], Some("hub-1"))
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .insert_pulses_batch_for_node_with_workspace(&[], Some("hub-1"))
            .unwrap(),
        0
    );
    assert_eq!(store.insert_probe_logs(&empty_probe).unwrap(), 0);
    assert_eq!(
        store
            .insert_probe_logs_for_workspace(&empty_probe, Some("ws-a"))
            .unwrap(),
        0
    );

    let resp = store.query_logs(&LogQuery::default(), 50).unwrap();
    assert_eq!(resp.total_matched, 0);
    assert!(resp.entries.is_empty());
}

#[test]
fn workspace_normalization_maps_blank_to_default_and_trims_valid_names() {
    let (_dir, store) = open_test_store();
    let now = Utc::now();

    store
        .insert_log_entry(&make_log_entry(now, "log:none", "ws-none", None))
        .unwrap();
    store
        .insert_log_entry(&make_log_entry(now, "log:empty", "ws-empty", Some("")))
        .unwrap();
    store
        .insert_log_entry(&make_log_entry(now, "log:spaces", "ws-spaces", Some("   ")))
        .unwrap();
    store
        .insert_log_entry(&make_log_entry(
            now,
            "log:trim",
            "ws-trimmed",
            Some("  ws-a  "),
        ))
        .unwrap();

    let pulse = make_pulse(
        now,
        "req-ws",
        "pulse:ws",
        StreamKind::GatewayPulse,
        Severity::Ok,
        Some(200),
        ErrorClass::None,
        "pulse-ws",
    );
    store
        .insert_pulse(&pulse, Some("hub-1"), Some("  ws-a  "))
        .unwrap();
    store
        .insert_pulses_batch_for_node_with_workspace(
            &[
                (pulse.clone(), None),
                (pulse.clone(), Some("   ".to_string())),
                (pulse, Some("  ws-a  ".to_string())),
            ],
            Some("hub-1"),
        )
        .unwrap();

    let default_resp = store
        .query_logs(
            &LogQuery {
                workspace_id: Some("default".to_string()),
                ..LogQuery::default()
            },
            50,
        )
        .unwrap();
    assert_eq!(default_resp.total_matched, 5);
    assert!(
        default_resp
            .entries
            .iter()
            .all(|e| e.workspace_id.as_deref() == Some("default"))
    );

    let ws_a_resp = store
        .query_logs(
            &LogQuery {
                workspace_id: Some("ws-a".to_string()),
                ..LogQuery::default()
            },
            50,
        )
        .unwrap();
    assert_eq!(ws_a_resp.total_matched, 3);
    assert!(
        ws_a_resp
            .entries
            .iter()
            .all(|e| e.workspace_id.as_deref() == Some("ws-a"))
    );
}

#[test]
fn secret_redaction_applies_across_all_ingest_and_snapshot_paths() {
    let (_dir, store) = open_test_store();
    let now = Utc::now();
    let secret = ["sk", "-", "supersecretvalue1234567890"].concat();

    store
        .insert_log_entry(&make_log_entry(
            now,
            "src:log",
            &format!("entry leaked {secret}"),
            None,
        ))
        .unwrap();

    let pulse = make_pulse(
        now,
        "req-red",
        "src:pulse",
        StreamKind::GatewayPulse,
        Severity::Ok,
        Some(200),
        ErrorClass::None,
        &format!("pulse leaked {secret}"),
    );
    store.insert_pulse(&pulse, Some("hub-1"), None).unwrap();

    store
        .insert_probe_logs(&ProbeLogBatch {
            node_id: "edge-red".to_string(),
            sent_at: now,
            records: vec![ProbeLogRecord {
                ts: now,
                service: "sing-box".to_string(),
                severity: Severity::Warn,
                message: format!("probe leaked {secret}"),
            }],
        })
        .unwrap();

    store
        .record_config_snapshot(
            "abc123",
            "apply",
            Some("plan-1"),
            &format!("applied with {secret}"),
            "server:\n  port: 18080\n",
        )
        .unwrap();

    let logs = store.query_logs(&LogQuery::default(), 50).unwrap();
    assert_eq!(logs.total_matched, 3);
    for entry in &logs.entries {
        assert!(!entry.message.contains(&secret));
    }

    let snaps = store.recent_config_snapshots(10).unwrap();
    assert_eq!(snaps.len(), 1);
    assert!(!snaps[0].summary.contains(&secret));
}

#[test]
fn query_logs_source_prefix_range_and_like_metacharacters() {
    let (_dir, store) = open_test_store();
    let now = Utc::now();

    store
        .insert_log_entry(&make_log_entry(now, "probe", "exact source", None))
        .unwrap();
    store
        .insert_log_entry(&make_log_entry(now, "PROBE:edge-1", "colon child", None))
        .unwrap();
    store
        .insert_log_entry(&make_log_entry(now, "probe2", "sibling name", None))
        .unwrap();
    store
        .insert_log_entry(&make_log_entry(now, "probe;x", "semicolon boundary", None))
        .unwrap();
    store
        .insert_log_entry(&make_log_entry(
            now,
            "misc",
            r"literal 100% match_key \path",
            None,
        ))
        .unwrap();

    let src_resp = store
        .query_logs(
            &LogQuery {
                source: Some("probe".to_string()),
                ..LogQuery::default()
            },
            50,
        )
        .unwrap();
    assert_eq!(src_resp.total_matched, 2);
    let matched_sources: Vec<&str> = src_resp.entries.iter().map(|e| e.source.as_str()).collect();
    assert!(matched_sources.contains(&"probe"));
    assert!(matched_sources.contains(&"PROBE:edge-1"));

    let pct_resp = store
        .query_logs(
            &LogQuery {
                keyword: Some("100%".to_string()),
                ..LogQuery::default()
            },
            50,
        )
        .unwrap();
    assert_eq!(pct_resp.total_matched, 1);
    assert_eq!(pct_resp.entries[0].source, "misc");

    let underscore_resp = store
        .query_logs(
            &LogQuery {
                keyword: Some("match_key".to_string()),
                ..LogQuery::default()
            },
            50,
        )
        .unwrap();
    assert_eq!(underscore_resp.total_matched, 1);

    let backslash_resp = store
        .query_logs(
            &LogQuery {
                keyword: Some(r"\path".to_string()),
                ..LogQuery::default()
            },
            50,
        )
        .unwrap();
    assert_eq!(backslash_resp.total_matched, 1);
}

#[test]
fn query_logs_only_errors_indexed_paths_and_limit_clamping() {
    let (_dir, store) = open_test_store();
    let now = Utc::now();

    let ok_pulse = make_pulse(
        now,
        "req-ok",
        "gw:ok",
        StreamKind::GatewayPulse,
        Severity::Ok,
        Some(200),
        ErrorClass::None,
        "ok",
    );
    let err_default = make_pulse(
        now + Duration::seconds(1),
        "req-err-def",
        "gw:err",
        StreamKind::GatewayPulse,
        Severity::Critical,
        Some(502),
        ErrorClass::UpstreamError,
        "bad gateway default",
    );
    let err_ws = make_pulse(
        now + Duration::seconds(2),
        "req-err-ws",
        "gw:err",
        StreamKind::GatewayPulse,
        Severity::Critical,
        Some(500),
        ErrorClass::Internal,
        "internal ws-b",
    );

    store.insert_pulse(&ok_pulse, Some("hub-1"), None).unwrap();
    store
        .insert_pulse(&err_default, Some("hub-1"), None)
        .unwrap();
    store
        .insert_pulse(&err_ws, Some("hub-1"), Some("ws-b"))
        .unwrap();

    let all_errs = store
        .query_logs(
            &LogQuery {
                only_errors: true,
                limit: 0,
                ..LogQuery::default()
            },
            MAX_STORE_QUERY_LIMIT + 100,
        )
        .unwrap();
    assert_eq!(all_errs.total_matched, 2);
    assert_eq!(all_errs.entries.len(), 1);
    assert!(all_errs.truncated);
    assert_eq!(all_errs.entries[0].req_id.as_deref(), Some("req-err-ws"));

    let ws_errs = store
        .query_logs(
            &LogQuery {
                workspace_id: Some("ws-b".to_string()),
                only_errors: true,
                limit: 10,
                ..LogQuery::default()
            },
            5,
        )
        .unwrap();
    assert_eq!(ws_errs.total_matched, 1);
    assert!(!ws_errs.truncated);
    assert_eq!(ws_errs.available_sources, vec!["gw:err".to_string()]);
}

#[test]
fn recent_pulses_excludes_probe_logs_and_isolates_workspaces() {
    let (_dir, store) = open_test_store();
    let now = Utc::now();

    let p1 = make_pulse(
        now,
        "req-1",
        "gw:a",
        StreamKind::GatewayPulse,
        Severity::Ok,
        Some(200),
        ErrorClass::None,
        "first",
    );
    let p2 = make_pulse(
        now + Duration::seconds(1),
        "req-2",
        "auth",
        StreamKind::AuditEvent,
        Severity::Ok,
        Some(201),
        ErrorClass::None,
        "second",
    );
    store
        .insert_pulses_batch_for_node(std::slice::from_ref(&p1), Some("hub-1"))
        .unwrap();
    store
        .insert_pulse(&p2, Some("hub-1"), Some("ws-iso"))
        .unwrap();
    store
        .insert_probe_logs_for_workspace(
            &ProbeLogBatch {
                node_id: "edge-1".to_string(),
                sent_at: now + Duration::seconds(2),
                records: vec![ProbeLogRecord {
                    ts: now + Duration::seconds(2),
                    service: "svc".to_string(),
                    severity: Severity::Ok,
                    message: "probe only".to_string(),
                }],
            },
            Some("ws-iso"),
        )
        .unwrap();

    let all_pulses = store.recent_pulses(10).unwrap();
    assert_eq!(all_pulses.len(), 2);
    assert_eq!(all_pulses[0].req_id, "req-2");
    assert_eq!(all_pulses[1].req_id, "req-1");

    let iso_pulses = store
        .recent_pulses_for_workspace(10, Some("ws-iso"))
        .unwrap();
    assert_eq!(iso_pulses.len(), 1);
    assert_eq!(iso_pulses[0].req_id, "req-2");
}

#[test]
fn concurrent_inserts_and_queries_preserve_consistency() {
    let (_dir, store) = open_test_store();
    let store = Arc::new(store);
    let mut handles = Vec::new();

    for worker in 0..4usize {
        let s = Arc::clone(&store);
        handles.push(thread::spawn(move || {
            let now = Utc::now();
            for i in 0..15usize {
                let ev = make_pulse(
                    now + Duration::milliseconds((worker * 100 + i) as i64),
                    &format!("req-{worker}-{i}"),
                    &format!("worker:{worker}"),
                    StreamKind::GatewayPulse,
                    Severity::Ok,
                    Some(200),
                    ErrorClass::None,
                    "concurrent pulse",
                );
                s.insert_pulse(&ev, Some("hub-1"), Some("ws-conc")).unwrap();
                let _ = s.recent_pulses_for_workspace(5, Some("ws-conc")).unwrap();
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let resp = store
        .query_logs(
            &LogQuery {
                workspace_id: Some("ws-conc".to_string()),
                limit: 100,
                ..LogQuery::default()
            },
            100,
        )
        .unwrap();
    assert_eq!(resp.total_matched, 60);
    assert_eq!(resp.available_sources.len(), 4);
}
