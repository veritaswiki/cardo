mod query_and_migration;
mod retention_and_wal;

use super::*;
use cardo_core::crypto::verify_mode_0600;
use cardo_core::model::{
    ErrorClass, LogQuery, ProbeLogBatch, ProbeLogRecord, Severity, StreamEvent, StreamKind,
};

#[allow(clippy::too_many_arguments)]
pub(super) fn make_stream_event(
    ts: DateTime<Utc>,
    req_id: impl Into<String>,
    source: impl Into<String>,
    endpoint_id: Option<&str>,
    severity: Severity,
    status: Option<u16>,
    err_class: ErrorClass,
    summary: impl Into<String>,
) -> StreamEvent {
    StreamEvent {
        ts,
        req_id: req_id.into(),
        source: source.into(),
        endpoint_id: endpoint_id.map(str::to_string),
        kind: StreamKind::GatewayPulse,
        severity,
        status,
        err_class,
        ttft_ms: Some(1),
        total_ms: Some(2),
        bytes: Some(32),
        redacted_summary: summary.into(),
    }
}

pub(super) fn make_metric_point(
    ts: DateTime<Utc>,
    node_id: impl Into<String>,
    active_streams: usize,
    dropped_events: u64,
) -> MetricPoint {
    MetricPoint {
        ts,
        node_id: node_id.into(),
        cpu_user_pct: Some(10.0),
        cpu_steal_pct: Some(0.5),
        mem_used_mib: Some(300),
        mem_total_mib: Some(1024),
        root_disk_pct: Some(42),
        active_streams,
        dropped_events,
        rss_kib: Some(18000),
    }
}

#[test]
fn enforces_0700_dir_0600_db_and_persists_redacted_logs_and_metrics() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("cardo-data");
    let store = KernelStore::open(&data_dir, None, 7).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dmode = std::fs::metadata(&data_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700);
    }
    verify_mode_0600(store.db_path()).unwrap();

    let now = Utc::now();
    store
        .insert_metric_point(&make_metric_point(
            now - Duration::days(8),
            "hub-local",
            0,
            0,
        ))
        .unwrap();
    store
        .insert_metric_point(&make_metric_point(now, "hub-local", 2, 1))
        .unwrap();

    let (_pruned_logs, pruned_metrics) = store.prune_expired(now).unwrap();
    assert_eq!(pruned_metrics, 1);

    let metrics = store.recent_metrics(10).unwrap();
    assert_eq!(metrics.len(), 1);
    assert_eq!(metrics[0].active_streams, 2);

    let secret_token = ["sk", "-", "supersecretvalue1234567890"].concat();
    store
        .insert_probe_logs(&ProbeLogBatch {
            node_id: "edge-1".into(),
            sent_at: now,
            records: vec![ProbeLogRecord {
                ts: now,
                service: "sing-box".into(),
                severity: Severity::Warn,
                message: format!("upstream 100%_retry failed with {secret_token}"),
            }],
        })
        .unwrap();

    let logs = store
        .query_logs(
            &LogQuery {
                source: Some("PROBE".into()),
                node_id: Some("edge-1".into()),
                only_errors: true,
                keyword: Some("100%_retry".into()),
                ..LogQuery::default()
            },
            100,
        )
        .unwrap();
    assert_eq!(logs.total_matched, 1);
    assert!(!logs.entries[0].message.contains(&secret_token));
    assert!(logs.entries[0].message.contains("[REDACTED_TOKEN]"));

    let non_matching = store
        .query_logs(
            &LogQuery {
                keyword: Some("100Xretry".into()),
                ..LogQuery::default()
            },
            100,
        )
        .unwrap();
    assert_eq!(non_matching.total_matched, 0);

    store
        .insert_pulse(
            &make_stream_event(
                now,
                "req-pulse-42",
                "ai_pipe:nmem",
                Some("nmem-local"),
                Severity::Ok,
                Some(200),
                ErrorClass::None,
                "POST /mcp/nmem/ro -> 200",
            ),
            Some("hub-local"),
            None,
        )
        .unwrap();
    let pulse_hit = store
        .query_logs(
            &LogQuery {
                source: Some("ai_pipe".into()),
                node_id: Some("hub-local".into()),
                keyword: Some("req-pulse-42".into()),
                ..LogQuery::default()
            },
            100,
        )
        .unwrap();
    assert_eq!(pulse_hit.total_matched, 1);
    assert_eq!(pulse_hit.entries[0].node_id.as_deref(), Some("hub-local"));

    store
        .record_config_snapshot("sha-a", "startup", None, "boot", "version: 1")
        .unwrap();
    store
        .record_config_snapshot("sha-b", "apply_plan", Some("plan_1"), "v2", "version: 2")
        .unwrap();
    store
        .record_config_snapshot("sha-a", "rollback", None, "rb", "version: 1")
        .unwrap();
    let snapshots = store.recent_config_snapshots(10).unwrap();
    assert_eq!(snapshots.len(), 3);
    assert_eq!(snapshots[0].sha256, "sha-a");
    assert_eq!(snapshots[0].action, "rollback");
}

#[test]
fn config_snapshot_roundtrip_and_limit_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let store = KernelStore::open(dir.path(), None, 7).unwrap();

    store
        .record_config_snapshot(
            "sha-1",
            "apply",
            Some("plan-1"),
            "ok",
            "server:\n  bind_host: 127.0.0.1\n",
        )
        .unwrap();
    store
        .record_config_snapshot(
            "sha-2",
            "apply",
            Some("plan-2"),
            "ok",
            "server:\n  bind_host: 127.0.0.1\n",
        )
        .unwrap();

    let rows = store.recent_config_snapshots(usize::MAX).unwrap();
    assert_eq!(rows.len(), 2);
    let one = store.recent_config_snapshots(0).unwrap();
    assert_eq!(one.len(), 1);
}
