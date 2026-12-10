use super::*;
use crate::model::{ErrorClass, Severity, StreamKind};
use chrono::{Duration, TimeZone, Utc};

fn sample_log_entry() -> LogEntry {
    LogEntry {
        id: Some(42),
        ts: Utc.with_ymd_and_hms(2026, 5, 1, 12, 0, 0).unwrap(),
        req_id: Some("req-42".to_string()),
        source: "probe:edge-01".to_string(),
        node_id: Some("edge-01".to_string()),
        service: Some("sing-box".to_string()),
        kind: StreamKind::ProbeLog,
        severity: Severity::Ok,
        status: Some(200),
        err_class: ErrorClass::None,
        ttft_ms: Some(12),
        total_ms: Some(25),
        bytes: Some(512),
        message: "ok 100%_sync 中文".to_string(),
        workspace_id: Some("ws-alpha".to_string()),
    }
}

#[test]
fn log_entry_is_error_checks_severity_err_class_and_status_threshold() {
    let mut entry = sample_log_entry();
    assert!(!log_entry_is_error(&entry));

    entry.severity = Severity::Unknown;
    entry.status = Some(399);
    assert!(!log_entry_is_error(&entry));

    entry.status = Some(400);
    assert!(log_entry_is_error(&entry));

    entry.status = Some(502);
    assert!(log_entry_is_error(&entry));

    entry.status = None;
    entry.err_class = ErrorClass::UpstreamTimeout;
    assert!(log_entry_is_error(&entry));

    entry.err_class = ErrorClass::None;
    entry.severity = Severity::Warn;
    assert!(log_entry_is_error(&entry));

    entry.severity = Severity::Critical;
    assert!(log_entry_is_error(&entry));
}

#[test]
fn matches_log_query_handles_whitespace_prefix_since_and_keyword_fields() {
    let entry = sample_log_entry();
    let whitespace_query = LogQuery {
        workspace_id: Some("   ".to_string()),
        source: Some(" \t ".to_string()),
        node_id: Some("".to_string()),
        service: Some("  ".to_string()),
        keyword: Some("   ".to_string()),
        ..Default::default()
    };
    assert!(matches_log_query(&entry, &whitespace_query));

    assert!(matches_log_query(
        &entry,
        &LogQuery {
            source: Some("  PROBE ".to_string()),
            ..Default::default()
        }
    ));
    assert!(!matches_log_query(
        &entry,
        &LogQuery {
            source: Some("prob".to_string()),
            ..Default::default()
        }
    ));

    assert!(matches_log_query(
        &entry,
        &LogQuery {
            since: Some(entry.ts),
            ..Default::default()
        }
    ));
    assert!(!matches_log_query(
        &entry,
        &LogQuery {
            since: Some(entry.ts + Duration::milliseconds(1)),
            ..Default::default()
        }
    ));

    assert!(!matches_log_query(
        &entry,
        &LogQuery {
            only_errors: true,
            ..Default::default()
        }
    ));
    assert!(!matches_log_query(
        &entry,
        &LogQuery {
            kind: Some(StreamKind::GatewayPulse),
            ..Default::default()
        }
    ));

    for kw in ["100%_SYNC", "中文", "EDGE-01", "SING-BOX", "REQ-42", "none"] {
        assert!(matches_log_query(
            &entry,
            &LogQuery {
                keyword: Some(kw.to_string()),
                ..Default::default()
            }
        ));
    }
}

#[test]
fn dedup_key_suppresses_row_id_when_req_id_present_and_preserves_when_absent() {
    let live_entry = LogEntry {
        id: None,
        ..sample_log_entry()
    };
    let sqlite_entry = LogEntry {
        id: Some(999),
        ..sample_log_entry()
    };
    assert_eq!(live_entry.dedup_key(), sqlite_entry.dedup_key());
    assert_eq!(sqlite_entry.dedup_key().row_id, None);

    let file_row_a = LogEntry {
        id: Some(1),
        req_id: None,
        ..sample_log_entry()
    };
    let file_row_b = LogEntry {
        id: Some(2),
        req_id: None,
        ..sample_log_entry()
    };
    assert_ne!(file_row_a.dedup_key(), file_row_b.dedup_key());
    assert_eq!(file_row_a.dedup_key().row_id, Some(1));
    assert_eq!(file_row_b.dedup_key().row_id, Some(2));
}

#[test]
fn wire_serde_defaults_and_optional_workspace_omission_hold() {
    let parsed: LogQuery = serde_json::from_str("{}").unwrap();
    assert_eq!(parsed.limit, 200);
    assert!(!parsed.only_errors);
    assert!(parsed.workspace_id.is_none());

    let hub = HubSnapshot {
        version: crate::CARDO_VERSION.to_string(),
        generated_at: Utc::now(),
        overall: Severity::Ok,
        active_streams: 1,
        dropped_events: 0,
        alerts: Vec::new(),
        groups: Vec::new(),
        modules: Vec::new(),
        update: UpdateStatusView::default(),
        workspace_id: None,
    };
    let hub_val = serde_json::to_value(&hub).unwrap();
    assert!(hub_val.get("workspace_id").is_none());
    assert_eq!(hub_val["update"]["state"], "idle");
    assert_eq!(hub_val["update"]["current_version"], crate::CARDO_VERSION);

    let net = NetworkSnapshot {
        generated_at: Utc::now(),
        tailscale_online: true,
        tailscale_self_ip: None,
        nodes: Vec::new(),
        ingress_routes: Vec::new(),
        tailscale_exposures: Vec::new(),
        workspace_id: None,
    };
    let net_val = serde_json::to_value(&net).unwrap();
    assert!(net_val.get("workspace_id").is_none());
    assert_eq!(net_val["tailscale_online"], true);

    let ai = AiConnectSnapshot {
        generated_at: Utc::now(),
        mcp_profiles: Vec::new(),
        model_contracts: Vec::new(),
        client_snippets: Vec::new(),
        recent_plans: Vec::new(),
        control_mcp_path: "/cardo/mcp".to_string(),
        can_rollback: false,
        workspace_id: Some("ws-1".to_string()),
    };
    let ai_val = serde_json::to_value(&ai).unwrap();
    assert_eq!(ai_val["workspace_id"], "ws-1");
    assert_eq!(ai_val["control_mcp_path"], "/cardo/mcp");

    let batch = ProbeLogBatch {
        node_id: "edge-01".to_string(),
        sent_at: Utc::now(),
        records: vec![ProbeLogRecord {
            ts: Utc::now(),
            service: "svc".to_string(),
            severity: Severity::Warn,
            message: "msg".to_string(),
        }],
    };
    let batch_json = serde_json::to_string(&batch).unwrap();
    let batch_rt: ProbeLogBatch = serde_json::from_str(&batch_json).unwrap();
    assert_eq!(batch_rt, batch);
}
