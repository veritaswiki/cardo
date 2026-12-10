use crate::http_util::require_caller_auth;
use crate::state::{KernelState, YinHealthProjection};
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, Method};
use axum::response::{IntoResponse, Response};
use cardo_core::model::ApiEnvelope;
use std::sync::Arc;

pub(super) async fn api_probe_health_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    if let Err(resp) = require_caller_auth(
        &state,
        &rt,
        &Method::GET,
        "/api/probe/health",
        &headers,
        Some("admin:read"),
    )
    .await
    {
        return resp;
    }

    let snapshot: Arc<YinHealthProjection> = state.load_yin_health_snapshot();
    Json(ApiEnvelope::ok((*snapshot).clone())).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderValue, StatusCode, header};
    use cardo_core::config::{CardoConfig, SecretRef};
    use cardo_core::crypto::write_file_0600;
    use cardo_core::model::{DiskUsageView, ProbeHeartbeat, ServiceUnitStatus, Severity};
    use chrono::Utc;

    fn init_health_test_state(admin_token: Option<&str>) -> (tempfile::TempDir, Arc<KernelState>) {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = CardoConfig::default();
        cfg.server.data_dir = dir.path().join("data");
        if let Some(tok) = admin_token {
            let tok_path = dir.path().join("admin.token");
            write_file_0600(&tok_path, tok.as_bytes()).unwrap();
            cfg.identity.admin_bearer_token =
                Some(SecretRef::new(format!("file:{}", tok_path.display())));
        }
        let (state, _rx) = KernelState::initialize(cfg, None).unwrap();
        (dir, state)
    }

    fn make_heartbeat(node_id: &str, role: &str, disk_pct: u8) -> ProbeHeartbeat {
        ProbeHeartbeat {
            node_id: node_id.to_string(),
            hostname: "edge-host".to_string(),
            role: role.to_string(),
            tailscale_ip: None,
            cpu_cores: 4,
            cpu_user_pct: 10.0,
            cpu_system_pct: 2.0,
            cpu_steal_pct: 0.5,
            mem_used_mib: 256,
            mem_total_mib: 2048,
            mem_avail_mib: 1792,
            load_1m: 0.2,
            uptime_secs: 600,
            rss_kib: Some(4096),
            disks: vec![DiskUsageView {
                mount: "/".to_string(),
                filesystem: "ext4".to_string(),
                total_gib: 50.0,
                used_gib: 10.0,
                avail_gib: 40.0,
                used_pct: disk_pct,
                severity: if disk_pct >= 90 {
                    Severity::Critical
                } else if disk_pct >= 80 {
                    Severity::Warn
                } else {
                    Severity::Ok
                },
            }],
            services: vec![ServiceUnitStatus {
                name: "cardo-probe".to_string(),
                scope: "system".to_string(),
                active: true,
                state: "active".to_string(),
                memory_mib: Some(6.0),
                latency_ms: Some(1),
            }],
            timestamp: Utc::now(),
            workspace_id: None,
        }
    }

    async fn decode_json(resp: Response) -> (StatusCode, serde_json::Value) {
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes).unwrap();
        (status, body)
    }

    #[tokio::test]
    async fn api_probe_health_enforces_auth_and_projects_redacted_atomic_snapshot() {
        let admin_tok = ["cardo_admin_", "0123456789abcdef0123456789abcdef"].concat();
        let (_dir, state) = init_health_test_state(Some(&admin_tok));

        let unauth_resp =
            api_probe_health_handler(State(Arc::clone(&state)), HeaderMap::new()).await;
        let (unauth_status, _) = decode_json(unauth_resp).await;
        assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);

        let secret_canary = ["sk", "-", "yinprojectioncanary9876543210"].concat();
        let hb = make_heartbeat("edge-01", &format!("relay-{secret_canary}"), 85);
        let published = state.publish_yin_heartbeat(&hb);
        assert_eq!(published.snapshot_seq, 1);
        assert!(published.initialized);

        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {admin_tok}")).unwrap(),
        );
        let resp = api_probe_health_handler(State(Arc::clone(&state)), headers).await;
        let (status, body) = decode_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["data"]["snapshot_seq"], 1);
        assert_eq!(body["data"]["node_count"], 1);
        assert_eq!(body["data"]["status"], "warn");
        let serialized = body.to_string();
        assert!(!serialized.contains(&secret_canary));
    }

    #[tokio::test]
    async fn api_probe_health_supports_concurrent_non_blocking_arc_swap_reads() {
        let (_dir, state) = init_health_test_state(None);
        let writer_state = Arc::clone(&state);
        let writer = tokio::spawn(async move {
            for i in 1u64..=32 {
                let hb = make_heartbeat(&format!("edge-{:02}", i % 4), "edge", 25);
                let _ = writer_state.publish_yin_heartbeat(&hb);
                tokio::task::yield_now().await;
            }
        });

        let mut readers = Vec::new();
        for _ in 0..8 {
            let reader_state = Arc::clone(&state);
            readers.push(tokio::spawn(async move {
                let mut prev_seq = 0u64;
                for _ in 0..16 {
                    let resp = api_probe_health_handler(
                        State(Arc::clone(&reader_state)),
                        HeaderMap::new(),
                    )
                    .await;
                    let (status, body) = decode_json(resp).await;
                    assert_eq!(status, StatusCode::OK);
                    let seq = body["data"]["snapshot_seq"].as_u64().unwrap();
                    assert!(seq >= prev_seq);
                    prev_seq = seq;
                    tokio::task::yield_now().await;
                }
            }));
        }

        writer.await.unwrap();
        for r in readers {
            r.await.unwrap();
        }
        assert_eq!(state.load_yin_health_snapshot().snapshot_seq, 32);
    }

    #[tokio::test]
    async fn api_probe_ingest_updates_arc_swap_projection_with_clustered_anomalies_and_queue_health()
     {
        use crate::api::probe::{api_probe_heartbeat_handler, api_probe_logs_handler};
        use axum::body::Body;
        use axum::extract::Request;
        use cardo_core::crypto::sign_probe_payload;
        use cardo_core::model::{ProbeLogBatch, ProbeLogRecord};

        let dir = tempfile::tempdir().unwrap();
        let probe_secret = "yin-integration-probe-secret-0123456789";
        let secret_path = dir.path().join("probe.hmac");
        write_file_0600(&secret_path, probe_secret.as_bytes()).unwrap();

        let mut cfg = CardoConfig::default();
        cfg.server.data_dir = dir.path().join("data");
        cfg.ledger.accept_probe_logs = true;
        cfg.identity.probe_hmac_secret =
            Some(SecretRef::new(format!("file:{}", secret_path.display())));
        let (state, _pulse_rx) = KernelState::initialize(cfg, None).unwrap();

        let sign_req = |uri: &str, node: &str, nonce: &str, body: Vec<u8>| -> Request {
            let ts = Utc::now().timestamp();
            let sig = sign_probe_payload(probe_secret.as_bytes(), ts, nonce, &body).unwrap();
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .header("x-cardo-node", node)
                .header("x-cardo-timestamp", ts.to_string())
                .header("x-cardo-nonce", nonce)
                .header("x-cardo-signature", sig)
                .body(Body::from(body))
                .unwrap()
        };

        let hb = make_heartbeat("edge-int-01", "relay", 40);
        let hb_req = sign_req(
            "/api/probe/heartbeat",
            "edge-int-01",
            "nonce-hb-1",
            serde_json::to_vec(&hb).unwrap(),
        );
        let (hb_status, _) =
            decode_json(api_probe_heartbeat_handler(State(Arc::clone(&state)), hb_req).await).await;
        assert_eq!(hb_status, StatusCode::OK);

        let canary = ["sk", "-", "kernelprobeclustersecret987654"].concat();
        let mut records = Vec::new();
        for i in 0..40 {
            records.push(ProbeLogRecord {
                ts: Utc::now(),
                service: "relay-svc".to_string(),
                severity: Severity::Critical,
                message: format!(
                    "ERROR upstream 198.51.100.{}:443 failed latency={}ms token={canary}",
                    (i % 200) + 1,
                    50 + i
                ),
            });
        }
        let batch = ProbeLogBatch {
            node_id: "edge-int-01".to_string(),
            sent_at: Utc::now(),
            records,
        };
        let log_req = sign_req(
            "/api/probe/logs",
            "edge-int-01",
            "nonce-log-1",
            serde_json::to_vec(&batch).unwrap(),
        );
        let (log_status, _) =
            decode_json(api_probe_logs_handler(State(Arc::clone(&state)), log_req).await).await;
        assert_eq!(log_status, StatusCode::OK);

        let resp = api_probe_health_handler(State(Arc::clone(&state)), HeaderMap::new()).await;
        let (status, body) = decode_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["snapshot_seq"], 2);
        assert_eq!(body["data"]["node_count"], 1);
        assert_eq!(body["data"]["total_probe_log_events"], 40);
        assert_eq!(body["data"]["anomaly_probe_log_events"], 40);
        assert_eq!(
            body["data"]["anomaly_clusters"].as_array().unwrap().len(),
            1
        );
        assert_eq!(body["data"]["anomaly_clusters"][0]["count"], 40);
        assert_eq!(body["data"]["queue_health"]["status"], "ok");
        assert!(!body.to_string().contains(&canary));
    }

    #[tokio::test]
    async fn chaos_malformed_and_oversized_probe_frames_never_block_yang_plane_or_leak_secrets() {
        use crate::api::probe::{api_probe_heartbeat_handler, api_probe_logs_handler};
        use axum::body::Body;
        use axum::extract::Request;
        use cardo_core::crypto::sign_probe_payload;
        use cardo_core::model::{
            ErrorClass, ProbeLogBatch, ProbeLogRecord, StreamEvent, StreamKind,
        };
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        let probe_secret = "yin-chaos-probe-secret-abcdef0123456789";
        let secret_path = dir.path().join("probe.hmac");
        write_file_0600(&secret_path, probe_secret.as_bytes()).unwrap();

        let mut cfg = CardoConfig::default();
        cfg.server.data_dir = dir.path().join("data");
        cfg.server.max_request_body_bytes = 64 * 1024;
        cfg.ledger.accept_probe_logs = true;
        cfg.identity.probe_hmac_secret =
            Some(SecretRef::new(format!("file:{}", secret_path.display())));
        let (state, _pulse_rx) = KernelState::initialize(cfg, None).unwrap();

        let secret_canary = ["sk", "-", "chaosframecanarysecret1234567890"].concat();
        let chaos_state = Arc::clone(&state);
        let canary_for_chaos = secret_canary.clone();
        let chaos_writer = tokio::spawn(async move {
            let sign_req = |uri: &str, node: &str, nonce: &str, body: Vec<u8>| -> Request {
                let ts = Utc::now().timestamp();
                let sig = sign_probe_payload(probe_secret.as_bytes(), ts, nonce, &body).unwrap();
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .header("x-cardo-node", node)
                    .header("x-cardo-timestamp", ts.to_string())
                    .header("x-cardo-nonce", nonce)
                    .header("x-cardo-signature", sig)
                    .body(Body::from(body))
                    .unwrap()
            };

            let malformed_frames: Vec<Vec<u8>> = vec![
                vec![0xff, 0xfe, 0x80, 0x00, 0xc3, 0x28],
                b"{not-valid-json".to_vec(),
                vec![b'A'; 96 * 1024],
                format!("{{\"node_id\":\"edge-chaos\",\"bad\":\"{canary_for_chaos}\"}}")
                    .into_bytes(),
            ];

            for (idx, frame) in malformed_frames.into_iter().enumerate() {
                let req_hb = sign_req(
                    "/api/probe/heartbeat",
                    "edge-chaos",
                    &format!("chaos-hb-{idx}"),
                    frame.clone(),
                );
                let resp_hb =
                    api_probe_heartbeat_handler(State(Arc::clone(&chaos_state)), req_hb).await;
                assert!(resp_hb.status().is_client_error());
                let (_, body_hb) = decode_json(resp_hb).await;
                assert!(!body_hb.to_string().contains(&canary_for_chaos));

                let req_log = sign_req(
                    "/api/probe/logs",
                    "edge-chaos",
                    &format!("chaos-log-{idx}"),
                    frame,
                );
                let resp_log =
                    api_probe_logs_handler(State(Arc::clone(&chaos_state)), req_log).await;
                assert!(resp_log.status().is_client_error());
                let (_, body_log) = decode_json(resp_log).await;
                assert!(!body_log.to_string().contains(&canary_for_chaos));
            }

            for burst in 0..40usize {
                let mut records = Vec::with_capacity(4);
                for k in 0..4usize {
                    records.push(ProbeLogRecord {
                        ts: Utc::now(),
                        service: format!("svc-{}", (burst + k) % 3),
                        severity: Severity::Critical,
                        message: format!(
                            "ERROR storm-pattern-{burst}-{k} 中文🦀 key={canary_for_chaos} {}",
                            "z".repeat(512)
                        ),
                    });
                }
                let batch = ProbeLogBatch {
                    node_id: "edge-chaos".to_string(),
                    sent_at: Utc::now(),
                    records,
                };
                let req = sign_req(
                    "/api/probe/logs",
                    "edge-chaos",
                    &format!("chaos-storm-{burst}"),
                    serde_json::to_vec(&batch).unwrap(),
                );
                let resp = api_probe_logs_handler(State(Arc::clone(&chaos_state)), req).await;
                assert_eq!(resp.status(), StatusCode::OK);
            }
        });

        let mut yang_readers = Vec::new();
        for worker in 0..6 {
            let st = Arc::clone(&state);
            let canary_check = secret_canary.clone();
            yang_readers.push(tokio::spawn(async move {
                let mut prev_seq = 0u64;
                for step in 0..64u64 {
                    let started = Instant::now();
                    let _rt = st.runtime.load();
                    let snap = st.load_yin_health_snapshot();
                    let elapsed = started.elapsed();
                    assert!(
                        elapsed < Duration::from_millis(50),
                        "Yang read blocked for {elapsed:?}"
                    );
                    assert!(snap.snapshot_seq >= prev_seq);
                    prev_seq = snap.snapshot_seq;
                    assert!(snap.anomaly_clusters.len() <= 32);
                    assert!(snap.nodes.len() <= 128);
                    for cluster in &snap.anomaly_clusters {
                        assert!(!cluster.pattern.contains(&canary_check));
                        assert!(!cluster.sample.contains(&canary_check));
                    }
                    if step % 8 == 0 {
                        st.emit_pulse(StreamEvent {
                            ts: Utc::now(),
                            req_id: format!("yang-{worker}-{step}"),
                            source: "yang-plane".to_string(),
                            endpoint_id: None,
                            kind: StreamKind::GatewayPulse,
                            severity: Severity::Ok,
                            status: Some(200),
                            err_class: ErrorClass::None,
                            ttft_ms: Some(1),
                            total_ms: Some(2),
                            bytes: Some(64),
                            redacted_summary: "yang ok".to_string(),
                        });
                    }
                    tokio::task::yield_now().await;
                }
            }));
        }

        chaos_writer.await.unwrap();
        for r in yang_readers {
            r.await.unwrap();
        }

        let final_snap = state.load_yin_health_snapshot();
        assert_eq!(final_snap.anomaly_clusters.len(), 32);
        assert!(final_snap.dropped_anomaly_clusters > 0);
        assert_eq!(final_snap.total_probe_log_events, 160);
        assert_eq!(final_snap.anomaly_probe_log_events, 160);
        let serialized = serde_json::to_string(&*final_snap).unwrap();
        assert!(!serialized.contains(&secret_canary));
    }
}
