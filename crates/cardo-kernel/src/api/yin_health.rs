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
}
