//! Three Core Primitives (`Endpoint`, `Policy`, `StreamEvent`) and stable wire DTOs
//! shared across `cardo-modules`, `cardo-kernel`, `cardo-probe`, and `web/`.
//!
//! Every enum and struct serializes with `snake_case` field/variant names to keep
//! Rust and TypeScript wire contracts 100% locked.

mod primitives;
mod snapshots;
mod tenant;

pub use primitives::*;
pub use snapshots::*;
pub use tenant::*;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn wire_dto_serialization_uses_snake_case() {
        let env = ApiEnvelope::<String>::err(
            "policy_blocked",
            ErrorClass::PolicyBlocked,
            "write tool blocked",
        );
        let json = serde_json::to_value(&env).unwrap();
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"]["err_class"], "policy_blocked");

        let ev = StreamEvent {
            ts: Utc::now(),
            req_id: "req-1".into(),
            source: "ai_pipe".into(),
            endpoint_id: Some("nmem-local".into()),
            kind: StreamKind::GatewayPulse,
            severity: Severity::Ok,
            status: Some(200),
            err_class: ErrorClass::None,
            ttft_ms: Some(12),
            total_ms: Some(34),
            bytes: Some(512),
            redacted_summary: "POST /mcp/nmem/ro -> 200".into(),
        };
        let ev_json = serde_json::to_value(&ev).unwrap();
        assert_eq!(ev_json["kind"], "gateway_pulse");
        assert_eq!(ev_json["err_class"], "none");
        assert_eq!(ev_json["severity"], "ok");
    }

    #[test]
    fn severity_order_rank_inference_and_enum_str_roundtrip() {
        assert!(Severity::Ok < Severity::Unknown);
        assert!(Severity::Unknown < Severity::Warn);
        assert!(Severity::Warn < Severity::Critical);
        assert_eq!(
            Severity::max_severity(Severity::Unknown, Severity::Critical),
            Severity::Critical
        );
        assert_eq!(
            Severity::max_severity(Severity::Warn, Severity::Unknown),
            Severity::Warn
        );
        assert_eq!(
            Severity::infer_from_log_line("ERROR upstream failed"),
            Severity::Critical
        );
        assert_eq!(
            Severity::infer_from_log_line("FATAL panic in worker"),
            Severity::Critical
        );
        assert_eq!(
            Severity::infer_from_log_line("CRIT disk full"),
            Severity::Critical
        );
        assert_eq!(
            Severity::infer_from_log_line("WARN slow response"),
            Severity::Warn
        );
        assert_eq!(
            Severity::infer_from_log_line("INFO started cleanly"),
            Severity::Ok
        );

        for sev in [
            Severity::Ok,
            Severity::Unknown,
            Severity::Warn,
            Severity::Critical,
        ] {
            assert_eq!(serde_json::to_value(sev).unwrap(), sev.as_str());
            assert_eq!(sev.as_str().parse::<Severity>().unwrap(), sev);
        }

        for kind in [
            StreamKind::SystemdLog,
            StreamKind::FileLog,
            StreamKind::ProbeLog,
            StreamKind::GatewayPulse,
            StreamKind::AuditEvent,
        ] {
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_str());
            assert_eq!(kind.as_str().parse::<StreamKind>().unwrap(), kind);
        }

        for ec in [
            ErrorClass::None,
            ErrorClass::AuthDenied,
            ErrorClass::PolicyBlocked,
            ErrorClass::BadHeader,
            ErrorClass::UpstreamTimeout,
            ErrorClass::UpstreamError,
            ErrorClass::RateLimited,
            ErrorClass::BudgetExceeded,
            ErrorClass::Truncated,
            ErrorClass::ConfigInvalid,
            ErrorClass::Internal,
        ] {
            assert_eq!(serde_json::to_value(ec).unwrap(), ec.as_str());
            assert_eq!(ec.as_str().parse::<ErrorClass>().unwrap(), ec);
        }
    }

    #[test]
    fn canonical_matches_log_query_handles_source_prefix_req_id_and_errors() {
        let now = Utc::now();
        let entry = LogEntry {
            id: Some(1),
            ts: now,
            req_id: Some("req-abc-999".to_string()),
            source: "probe:edge-01".to_string(),
            node_id: Some("edge-01".to_string()),
            service: Some("sing-box".to_string()),
            kind: StreamKind::ProbeLog,
            severity: Severity::Warn,
            status: Some(502),
            err_class: ErrorClass::UpstreamError,
            ttft_ms: None,
            total_ms: None,
            bytes: None,
            message: "upstream 100%_retry failed".to_string(),
            workspace_id: Some("ws-team-a".to_string()),
        };

        assert!(log_entry_is_error(&entry));
        assert!(matches_log_query(
            &entry,
            &LogQuery {
                workspace_id: Some("ws-team-a".to_string()),
                ..Default::default()
            }
        ));
        assert!(!matches_log_query(
            &entry,
            &LogQuery {
                workspace_id: Some("ws-team-b".to_string()),
                ..Default::default()
            }
        ));
        assert!(matches_log_query(
            &entry,
            &LogQuery {
                source: Some("PROBE".to_string()),
                ..Default::default()
            }
        ));
        assert!(matches_log_query(
            &entry,
            &LogQuery {
                source: Some("probe:edge-01".to_string()),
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
                keyword: Some("REQ-ABC-999".to_string()),
                ..Default::default()
            }
        ));
        assert!(matches_log_query(
            &entry,
            &LogQuery {
                keyword: Some("100%_retry".to_string()),
                ..Default::default()
            }
        ));
        assert!(!matches_log_query(
            &entry,
            &LogQuery {
                keyword: Some("100Xretry".to_string()),
                ..Default::default()
            }
        ));
    }
}
