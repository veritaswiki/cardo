use crate::http_util::{
    PulseParams, api_err, emit_gateway_pulse, read_body_bounded, safe_utf8_prefix, scrub_text,
};
use crate::state::{KernelState, RuntimeState, resolve_secret_value};
use crate::store::DEFAULT_WORKSPACE_ID;
use axum::Json;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use cardo_core::crypto::MAX_REPLAY_NONCE_BYTES;
use cardo_core::model::{
    ApiEnvelope, ErrorClass, ProbeHeartbeat, ProbeHeartbeatAck, ProbeLogBatch, ProbeLogsAck,
    Severity, StreamKind,
};
use chrono::Utc;
use std::sync::Arc;
use tracing::warn;

pub const MAX_PROBE_LOG_BATCH_RECORDS: usize = 1_000;
pub const MAX_PROBE_LOG_MESSAGE_BYTES: usize = 16 * 1024;
pub const MAX_PROBE_HEARTBEAT_DISKS: usize = 64;
pub const MAX_PROBE_HEARTBEAT_SERVICES: usize = 128;
pub const MAX_PROBE_FIELD_BYTES: usize = 128;

fn sanitize_probe_field(rt: &RuntimeState, raw: &str) -> String {
    let bounded = safe_utf8_prefix(raw, MAX_PROBE_FIELD_BYTES);
    scrub_text(rt, bounded)
}

fn verify_probe_hmac_request(
    state: &KernelState,
    rt: &RuntimeState,
    headers: &HeaderMap,
    raw_body: &[u8],
) -> std::result::Result<String, Response> {
    let Some(ref secret_ref) = rt.config.identity.probe_hmac_secret else {
        return Err(api_err(
            rt,
            StatusCode::UNAUTHORIZED,
            "probe_auth_unconfigured",
            ErrorClass::AuthDenied,
            "probe HMAC secret is not configured",
        ));
    };

    let secret = match resolve_secret_value(rt, secret_ref) {
        Ok(s) => s,
        Err(_) => {
            return Err(api_err(
                rt,
                StatusCode::SERVICE_UNAVAILABLE,
                "probe_secret_unavailable",
                ErrorClass::AuthDenied,
                "probe HMAC secret reference unavailable",
            ));
        }
    };

    let node_id = headers
        .get("x-cardo-node")
        .and_then(|v| v.to_str().ok())
        .filter(|raw| !raw.chars().any(char::is_control))
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= MAX_PROBE_FIELD_BYTES
                && !s.chars().any(|c| c.is_control() || c.is_whitespace())
        })
        .ok_or_else(|| {
            api_err(
                rt,
                StatusCode::UNAUTHORIZED,
                "missing_probe_node",
                ErrorClass::AuthDenied,
                "missing or invalid X-Cardo-Node header",
            )
        })?;

    let timestamp: i64 = headers
        .get("x-cardo-timestamp")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .ok_or_else(|| {
            api_err(
                rt,
                StatusCode::UNAUTHORIZED,
                "missing_probe_timestamp",
                ErrorClass::AuthDenied,
                "missing or invalid X-Cardo-Timestamp header",
            )
        })?;

    let signature = headers
        .get("x-cardo-signature")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            api_err(
                rt,
                StatusCode::UNAUTHORIZED,
                "missing_probe_signature",
                ErrorClass::AuthDenied,
                "missing X-Cardo-Signature header",
            )
        })?;

    let nonce = match headers.get("x-cardo-nonce") {
        Some(val) => {
            let valid = val
                .to_str()
                .ok()
                .filter(|raw| !raw.chars().any(char::is_control))
                .map(str::trim)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= MAX_REPLAY_NONCE_BYTES
                        && !s.chars().any(char::is_control)
                });
            match valid {
                Some(n) => n,
                None => {
                    return Err(api_err(
                        rt,
                        StatusCode::UNAUTHORIZED,
                        "invalid_probe_nonce",
                        ErrorClass::AuthDenied,
                        "invalid X-Cardo-Nonce header",
                    ));
                }
            }
        }
        None => node_id,
    };

    let now_ts = Utc::now().timestamp();
    if let Err(err) = state.replay_guard.verify_and_record(
        secret.as_bytes(),
        timestamp,
        nonce,
        raw_body,
        signature,
        now_ts,
    ) {
        let clean_err = scrub_text(rt, &err.to_string());
        let summary = format!("probe HMAC rejected for '{node_id}': {clean_err}");
        emit_gateway_pulse(
            state,
            PulseParams {
                req_id: None,
                source: format!("probe:{node_id}"),
                endpoint_id: Some(format!("node:{node_id}")),
                kind: StreamKind::AuditEvent,
                severity: Severity::Warn,
                status: Some(StatusCode::UNAUTHORIZED.as_u16()),
                err_class: ErrorClass::AuthDenied,
                ttft_ms: None,
                total_ms: None,
                bytes: Some(raw_body.len() as u64),
                summary: &summary,
            },
        );
        return Err(api_err(
            rt,
            StatusCode::UNAUTHORIZED,
            "probe_hmac_invalid",
            ErrorClass::AuthDenied,
            clean_err,
        ));
    }

    Ok(node_id.to_string())
}

pub(super) async fn api_probe_heartbeat_handler(
    State(state): State<Arc<KernelState>>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    let body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    let header_node_id = match verify_probe_hmac_request(&state, &rt, &parts.headers, &body) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut hb: ProbeHeartbeat = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_heartbeat_json",
                ErrorClass::PolicyBlocked,
                "invalid ProbeHeartbeat JSON payload",
            );
        }
    };

    hb.node_id = hb.node_id.trim().to_string();
    if hb.node_id.is_empty() || hb.node_id != header_node_id {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "probe_node_mismatch",
            ErrorClass::AuthDenied,
            "payload node_id does not match X-Cardo-Node header",
        );
    }

    if let Some(ws) = hb
        .workspace_id
        .as_deref()
        .map(str::trim)
        .filter(|w| !w.is_empty())
        && ws != DEFAULT_WORKSPACE_ID
    {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "probe_workspace_forbidden",
            ErrorClass::AuthDenied,
            "probe heartbeat workspace_id must be default",
        );
    }
    hb.workspace_id = Some(DEFAULT_WORKSPACE_ID.to_string());

    if hb.disks.len() > MAX_PROBE_HEARTBEAT_DISKS
        || hb.services.len() > MAX_PROBE_HEARTBEAT_SERVICES
    {
        return api_err(
            &rt,
            StatusCode::PAYLOAD_TOO_LARGE,
            "probe_heartbeat_too_large",
            ErrorClass::PolicyBlocked,
            format!(
                "probe heartbeat exceeds maximum of {MAX_PROBE_HEARTBEAT_DISKS} disks or {MAX_PROBE_HEARTBEAT_SERVICES} services"
            ),
        );
    }

    hb.hostname = sanitize_probe_field(&rt, &hb.hostname);
    hb.role = sanitize_probe_field(&rt, &hb.role);
    hb.tailscale_ip = hb
        .tailscale_ip
        .as_deref()
        .map(|ip| sanitize_probe_field(&rt, ip));
    for disk in &mut hb.disks {
        disk.mount = sanitize_probe_field(&rt, &disk.mount);
        disk.filesystem = sanitize_probe_field(&rt, &disk.filesystem);
    }
    for svc in &mut hb.services {
        svc.name = sanitize_probe_field(&rt, &svc.name);
        svc.scope = sanitize_probe_field(&rt, &svc.scope);
        svc.state = sanitize_probe_field(&rt, &svc.state);
    }

    let hb_db = hb.clone();
    let received_at = match state.with_store(move |s| s.upsert_heartbeat(&hb_db)).await {
        Ok(ts) => ts,
        Err(err) => {
            warn!(
                error = %scrub_text(&rt, &err.to_string()),
                "failed to persist probe heartbeat"
            );
            return api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "heartbeat_persist_failed",
                ErrorClass::Internal,
                "failed to persist probe heartbeat",
            );
        }
    };

    let _ = rt
        .modules
        .mesh()
        .ingest_probe_heartbeat_at(hb.clone(), received_at);
    let _ = state.publish_yin_heartbeat(&hb);
    state.invalidate_snapshots();

    Json(ApiEnvelope::ok(ProbeHeartbeatAck {
        accepted: true,
        node_id: hb.node_id,
    }))
    .into_response()
}

pub(super) async fn api_probe_logs_handler(
    State(state): State<Arc<KernelState>>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    if !rt.config.ledger.accept_probe_logs {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "probe_logs_disabled",
            ErrorClass::PolicyBlocked,
            "probe log ingestion is disabled in config",
        );
    }

    let (parts, body) = req.into_parts();
    let body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    let header_node_id = match verify_probe_hmac_request(&state, &rt, &parts.headers, &body) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut batch: ProbeLogBatch = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_probe_logs_json",
                ErrorClass::PolicyBlocked,
                "invalid ProbeLogBatch JSON payload",
            );
        }
    };

    batch.node_id = batch.node_id.trim().to_string();
    if batch.node_id.is_empty() || batch.node_id != header_node_id {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "probe_node_mismatch",
            ErrorClass::AuthDenied,
            "payload node_id does not match X-Cardo-Node header",
        );
    }

    if batch.records.len() > MAX_PROBE_LOG_BATCH_RECORDS {
        return api_err(
            &rt,
            StatusCode::PAYLOAD_TOO_LARGE,
            "probe_log_batch_too_large",
            ErrorClass::PolicyBlocked,
            format!("probe log batch exceeds maximum of {MAX_PROBE_LOG_BATCH_RECORDS} records"),
        );
    }

    for rec in &mut batch.records {
        rec.service = sanitize_probe_field(&rt, &rec.service);
        let bounded = safe_utf8_prefix(&rec.message, MAX_PROBE_LOG_MESSAGE_BYTES);
        rec.message = scrub_text(&rt, bounded);
    }

    let node_id = batch.node_id.clone();
    let batch_for_db = batch.clone();
    let persisted = match state
        .with_store(move |s| s.insert_probe_logs(&batch_for_db))
        .await
    {
        Ok(n) => n,
        Err(err) => {
            warn!(
                error = %scrub_text(&rt, &err.to_string()),
                "failed to persist probe log batch"
            );
            return api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "probe_logs_persist_failed",
                ErrorClass::Internal,
                "failed to persist probe log batch",
            );
        }
    };
    let _ = state.publish_yin_probe_logs(&batch);

    Json(ApiEnvelope::ok(ProbeLogsAck {
        ingested: persisted,
        node_id,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use cardo_core::config::{CardoConfig, SecretRef};
    use cardo_core::crypto::{sign_probe_payload, write_file_0600};
    use cardo_core::model::{DiskUsageView, LogQuery, ProbeLogRecord, ServiceUnitStatus};

    const TEST_PROBE_SECRET: &str = "unit-test-probe-hmac-secret-value";

    fn init_probe_test_state() -> (tempfile::TempDir, Arc<KernelState>) {
        let dir = tempfile::tempdir().unwrap();
        let secret_path = dir.path().join("probe.hmac");
        write_file_0600(&secret_path, TEST_PROBE_SECRET.as_bytes()).unwrap();

        let mut cfg = CardoConfig::default();
        cfg.server.data_dir = dir.path().join("data");
        cfg.ledger.accept_probe_logs = true;
        cfg.vault.extra_redact_patterns = vec!["PROBE_SENSITIVE_MARKER".to_string()];
        cfg.identity.probe_hmac_secret =
            Some(SecretRef::new(format!("file:{}", secret_path.display())));
        let (state, _rx) = KernelState::initialize(cfg, None).unwrap();
        (dir, state)
    }

    fn signed_probe_request(
        uri: &str,
        node_id: &str,
        nonce_header: Option<&str>,
        body: Vec<u8>,
    ) -> Request {
        let ts = Utc::now().timestamp();
        let signing_nonce = nonce_header.unwrap_or(node_id);
        let sig = sign_probe_payload(TEST_PROBE_SECRET.as_bytes(), ts, signing_nonce, &body)
            .unwrap_or_else(|_| "00".repeat(32));
        let mut builder = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("x-cardo-node", node_id)
            .header("x-cardo-timestamp", ts.to_string())
            .header("x-cardo-signature", sig);
        if let Some(nonce) = nonce_header {
            builder = builder.header("x-cardo-nonce", nonce);
        }
        builder.body(Body::from(body)).unwrap()
    }

    fn sample_heartbeat(node_id: &str) -> ProbeHeartbeat {
        ProbeHeartbeat {
            node_id: node_id.to_string(),
            hostname: "edge-host".to_string(),
            role: "edge".to_string(),
            tailscale_ip: Some("198.51.100.10".to_string()),
            cpu_cores: 4,
            cpu_user_pct: 12.5,
            cpu_system_pct: 2.5,
            cpu_steal_pct: 0.0,
            mem_used_mib: 512,
            mem_total_mib: 4096,
            mem_avail_mib: 3584,
            load_1m: 0.25,
            uptime_secs: 3600,
            rss_kib: Some(1024),
            disks: vec![DiskUsageView {
                mount: "/".to_string(),
                filesystem: "ext4".to_string(),
                total_gib: 100.0,
                used_gib: 20.0,
                avail_gib: 80.0,
                used_pct: 20,
                severity: Severity::Ok,
            }],
            services: vec![ServiceUnitStatus {
                name: "cardo-probe".to_string(),
                scope: "system".to_string(),
                active: true,
                state: "active".to_string(),
                memory_mib: Some(12.0),
                latency_ms: Some(2),
            }],
            timestamp: Utc::now(),
            workspace_id: None,
        }
    }

    async fn decode_json_response(resp: Response) -> (StatusCode, serde_json::Value) {
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes).unwrap();
        (status, body)
    }

    #[tokio::test]
    async fn invalid_probe_nonce_and_node_headers_return_401() {
        let (_dir, state) = init_probe_test_state();
        let hb = sample_heartbeat("edge-01");
        let payload = serde_json::to_vec(&hb).unwrap();

        let oversized_nonce = "x".repeat(MAX_REPLAY_NONCE_BYTES + 1);
        for bad_nonce in ["   ", oversized_nonce.as_str(), "bad\tnonce"] {
            let req = signed_probe_request(
                "/api/probe/heartbeat",
                "edge-01",
                Some(bad_nonce),
                payload.clone(),
            );
            let (status, json) =
                decode_json_response(api_probe_heartbeat_handler(State(state.clone()), req).await)
                    .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(json["error"]["code"], "invalid_probe_nonce");
        }

        let bad_node_req = signed_probe_request(
            "/api/probe/heartbeat",
            "edge 01",
            Some("valid-nonce-1"),
            payload,
        );
        let (status, json) = decode_json_response(
            api_probe_heartbeat_handler(State(state.clone()), bad_node_req).await,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(json["error"]["code"], "missing_probe_node");
    }

    #[tokio::test]
    async fn non_default_workspace_heartbeat_is_forbidden() {
        let (_dir, state) = init_probe_test_state();
        let mut hb = sample_heartbeat("edge-ws");
        hb.workspace_id = Some("ws-other-tenant".to_string());
        let payload = serde_json::to_vec(&hb).unwrap();
        let req = signed_probe_request(
            "/api/probe/heartbeat",
            "edge-ws",
            Some("nonce-ws-1"),
            payload,
        );

        let (status, json) =
            decode_json_response(api_probe_heartbeat_handler(State(state.clone()), req).await)
                .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(json["error"]["code"], "probe_workspace_forbidden");
        assert!(state.store.load_heartbeats().unwrap().is_empty());
    }

    #[tokio::test]
    async fn oversized_heartbeat_disks_and_services_return_413() {
        let (_dir, state) = init_probe_test_state();

        let mut hb_disks = sample_heartbeat("edge-disks");
        hb_disks.disks = (0..=MAX_PROBE_HEARTBEAT_DISKS)
            .map(|i| DiskUsageView {
                mount: format!("/mnt/d{i}"),
                filesystem: "ext4".to_string(),
                total_gib: 10.0,
                used_gib: 1.0,
                avail_gib: 9.0,
                used_pct: 10,
                severity: Severity::Ok,
            })
            .collect();
        let req_disks = signed_probe_request(
            "/api/probe/heartbeat",
            "edge-disks",
            Some("nonce-disks-1"),
            serde_json::to_vec(&hb_disks).unwrap(),
        );
        let (status, json) = decode_json_response(
            api_probe_heartbeat_handler(State(state.clone()), req_disks).await,
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(json["error"]["code"], "probe_heartbeat_too_large");

        let mut hb_svcs = sample_heartbeat("edge-svcs");
        hb_svcs.services = (0..=MAX_PROBE_HEARTBEAT_SERVICES)
            .map(|i| ServiceUnitStatus {
                name: format!("svc-{i}"),
                scope: "system".to_string(),
                active: true,
                state: "active".to_string(),
                memory_mib: None,
                latency_ms: None,
            })
            .collect();
        let req_svcs = signed_probe_request(
            "/api/probe/heartbeat",
            "edge-svcs",
            Some("nonce-svcs-1"),
            serde_json::to_vec(&hb_svcs).unwrap(),
        );
        let (status, json) =
            decode_json_response(api_probe_heartbeat_handler(State(state.clone()), req_svcs).await)
                .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(json["error"]["code"], "probe_heartbeat_too_large");
    }

    #[tokio::test]
    async fn heartbeat_fields_and_log_service_are_bounded_and_scrubbed() {
        let (_dir, state) = init_probe_test_state();
        let mut hb = sample_heartbeat("edge-scrub");
        hb.hostname = format!("host-PROBE_SENSITIVE_MARKER-{}", "h".repeat(200));
        hb.role = format!("role-PROBE_SENSITIVE_MARKER-{}", "r".repeat(200));
        hb.tailscale_ip = Some(format!(
            "198.51.100.9-PROBE_SENSITIVE_MARKER-{}",
            "i".repeat(200)
        ));
        hb.disks[0].mount = format!("/mnt/PROBE_SENSITIVE_MARKER/{}", "m".repeat(200));
        hb.services[0].name = format!("svc-PROBE_SENSITIVE_MARKER-{}", "s".repeat(200));

        let hb_req = signed_probe_request(
            "/api/probe/heartbeat",
            "edge-scrub",
            Some("nonce-scrub-hb"),
            serde_json::to_vec(&hb).unwrap(),
        );
        let (hb_status, _) =
            decode_json_response(api_probe_heartbeat_handler(State(state.clone()), hb_req).await)
                .await;
        assert_eq!(hb_status, StatusCode::OK);

        let stored_hbs = state.store.load_heartbeats().unwrap();
        let (stored_hb, _) = stored_hbs.get("edge-scrub").unwrap();
        assert!(!stored_hb.hostname.contains("PROBE_SENSITIVE_MARKER"));
        assert!(stored_hb.hostname.len() <= MAX_PROBE_FIELD_BYTES);
        assert!(!stored_hb.role.contains("PROBE_SENSITIVE_MARKER"));
        assert!(stored_hb.role.len() <= MAX_PROBE_FIELD_BYTES);
        let stored_ip = stored_hb.tailscale_ip.as_deref().unwrap();
        assert!(!stored_ip.contains("PROBE_SENSITIVE_MARKER"));
        assert!(stored_ip.len() <= MAX_PROBE_FIELD_BYTES);
        assert!(!stored_hb.disks[0].mount.contains("PROBE_SENSITIVE_MARKER"));
        assert!(stored_hb.disks[0].mount.len() <= MAX_PROBE_FIELD_BYTES);
        assert!(
            !stored_hb.services[0]
                .name
                .contains("PROBE_SENSITIVE_MARKER")
        );
        assert!(stored_hb.services[0].name.len() <= MAX_PROBE_FIELD_BYTES);

        let batch = ProbeLogBatch {
            node_id: "edge-scrub".to_string(),
            sent_at: Utc::now(),
            records: vec![ProbeLogRecord {
                ts: Utc::now(),
                service: format!("unit-PROBE_SENSITIVE_MARKER-{}", "u".repeat(200)),
                severity: Severity::Warn,
                message: "probe log ok".to_string(),
            }],
        };
        let log_req = signed_probe_request(
            "/api/probe/logs",
            "edge-scrub",
            Some("nonce-scrub-log"),
            serde_json::to_vec(&batch).unwrap(),
        );
        let (log_status, _) =
            decode_json_response(api_probe_logs_handler(State(state.clone()), log_req).await).await;
        assert_eq!(log_status, StatusCode::OK);

        let logs = state
            .store
            .query_logs(
                &LogQuery {
                    node_id: Some("edge-scrub".to_string()),
                    ..Default::default()
                },
                50,
            )
            .unwrap();
        assert_eq!(logs.entries.len(), 1);
        let stored_svc = logs.entries[0].service.as_deref().unwrap();
        assert!(!stored_svc.contains("PROBE_SENSITIVE_MARKER"));
        assert!(stored_svc.len() <= MAX_PROBE_FIELD_BYTES);
    }
}
