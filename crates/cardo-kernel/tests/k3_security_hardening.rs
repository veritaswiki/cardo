//! Wave 2B Slice K3 deterministic security & reliability tests:
//! - UTF-8 safe prefix slicing (zero panic-DoS across multi-byte boundaries)
//! - SQLite `LIMIT` clamping (prevents `usize::MAX as i64 == -1` unlimited reads)
//! - Admin log query filter length cap (`400` above 256 bytes, `200` at 256 bytes)
//! - Probe log batch record cap (`413` above 1,000 records) & UTF-8-safe message truncation
//! - Graceful pulse shutdown drain flushing queued pulses into SQLite

use anyhow::Result;
use cardo_core::config::{CardoConfig, SecretRef};
use cardo_core::crypto::{set_file_0600, sign_probe_payload};
use cardo_core::model::{
    ErrorClass, LogQuery, ProbeLogBatch, ProbeLogRecord, Severity, StreamEvent, StreamKind,
};
use cardo_kernel::http_util::safe_utf8_prefix;
use cardo_kernel::spawn_test_server;
use cardo_kernel::store::{KernelStore, MAX_STORE_QUERY_LIMIT, MetricPoint};
use chrono::Utc;
use std::time::Duration;
use tempfile::TempDir;

#[test]
fn safe_utf8_prefix_handles_multibyte_boundaries_without_panicking() {
    assert_eq!(safe_utf8_prefix("", 0), "");
    assert_eq!(safe_utf8_prefix("", 10), "");
    assert_eq!(safe_utf8_prefix("abcdef", 0), "");
    assert_eq!(safe_utf8_prefix("abcdef", 3), "abc");
    assert_eq!(safe_utf8_prefix("abcdef", 6), "abcdef");
    assert_eq!(safe_utf8_prefix("abcdef", 99), "abcdef");

    // 3-byte UTF-8 characters (CJK) and 4-byte UTF-8 characters (emoji)
    for sample in ["中文测试字符串", "a中b文c🦀d🚀e", "🦀🚀🔥✨"] {
        for max_bytes in 0..=(sample.len() + 4) {
            let prefix = safe_utf8_prefix(sample, max_bytes);
            assert!(
                prefix.len() <= max_bytes,
                "prefix byte len {} exceeded max_bytes {max_bytes} for {sample:?}",
                prefix.len()
            );
            assert!(
                sample.starts_with(prefix),
                "prefix {prefix:?} is not a prefix of {sample:?}"
            );
            // Verify the next character (if any) would strictly exceed max_bytes.
            if let Some(next_ch) = sample[prefix.len()..].chars().next() {
                assert!(
                    prefix.len() + next_ch.len_utf8() > max_bytes,
                    "prefix {prefix:?} stopped too early for max_bytes={max_bytes}"
                );
            }
        }
    }
}

#[test]
fn store_limit_clamping_prevents_sqlite_negative_limit_wraparound() -> Result<()> {
    let dir = TempDir::new()?;
    let store = KernelStore::open(dir.path(), Some(&dir.path().join("k3-limits.db")), 7)?;

    for i in 0..3 {
        store.insert_metric_point(&MetricPoint {
            ts: Utc::now(),
            node_id: format!("node-{i}"),
            cpu_user_pct: Some(1.0),
            cpu_steal_pct: Some(0.0),
            mem_used_mib: Some(128),
            mem_total_mib: Some(1024),
            root_disk_pct: Some(10),
            active_streams: 0,
            dropped_events: 0,
            rss_kib: Some(1024),
        })?;
        store.insert_pulse(
            &StreamEvent {
                ts: Utc::now(),
                req_id: format!("req-{i}"),
                source: "kernel".to_string(),
                endpoint_id: Some("ep".to_string()),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Ok,
                status: Some(200),
                err_class: ErrorClass::None,
                ttft_ms: Some(1),
                total_ms: Some(2),
                bytes: Some(10),
                redacted_summary: format!("pulse-{i}"),
            },
            None,
            None,
        )?;
        store.record_config_snapshot(&format!("sha-{i}"), "apply", None, "snap", "version: 1\n")?;
    }

    // 0 clamps to 1
    assert_eq!(store.recent_metrics(0)?.len(), 1);
    assert_eq!(store.recent_pulses_for_workspace(0, None)?.len(), 1);
    assert_eq!(store.recent_config_snapshots(0)?.len(), 1);

    // usize::MAX must clamp to MAX_STORE_QUERY_LIMIT (never wrap to -1 in SQLite)
    assert_eq!(store.recent_metrics(usize::MAX)?.len(), 3);
    assert_eq!(
        store.recent_pulses_for_workspace(usize::MAX, None)?.len(),
        3
    );
    assert_eq!(store.recent_config_snapshots(usize::MAX)?.len(), 3);

    let q = LogQuery {
        source: None,
        node_id: None,
        service: None,
        kind: None,
        only_errors: false,
        keyword: None,
        since: None,
        limit: usize::MAX,
        workspace_id: None,
    };
    let resp = store.query_logs(&q, usize::MAX)?;
    assert_eq!(resp.entries.len(), 3);
    const {
        assert!(MAX_STORE_QUERY_LIMIT >= 1_000);
    }
    Ok(())
}

#[tokio::test]
async fn admin_logs_rejects_oversized_filter_parameters_with_400() -> Result<()> {
    let dir = TempDir::new()?;
    let mut cfg = CardoConfig::default();
    cfg.server.bind_host = "127.0.0.1".to_string();
    cfg.server.data_dir = dir.path().to_path_buf();

    let (addr, _state, shutdown_tx) = spawn_test_server(cfg, None, None).await?;
    let client = reqwest::Client::new();

    // Exactly 256 bytes is allowed
    let ok_kw = "a".repeat(256);
    let ok_resp = client
        .get(format!("http://{addr}/api/logs?keyword={ok_kw}"))
        .send()
        .await?;
    assert_eq!(ok_resp.status(), reqwest::StatusCode::OK);

    // 257 bytes must fail closed with 400 BAD_REQUEST
    let too_long_kw = "a".repeat(257);
    let bad_resp = client
        .get(format!("http://{addr}/api/logs?keyword={too_long_kw}"))
        .send()
        .await?;
    assert_eq!(bad_resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: serde_json::Value = bad_resp.json().await?;
    assert_eq!(body["error"]["code"], "query_param_too_long");

    let _ = shutdown_tx.send(());
    Ok(())
}

#[tokio::test]
async fn probe_logs_rejects_oversized_batch_and_truncates_utf8_message() -> Result<()> {
    let dir = TempDir::new()?;
    let secret_path = dir.path().join("probe.secret");
    let secret_val = "k3-test-probe-hmac-secret-value-0123456789";
    std::fs::write(&secret_path, secret_val)?;
    set_file_0600(&secret_path)?;

    let mut cfg = CardoConfig::default();
    cfg.server.bind_host = "127.0.0.1".to_string();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.server.max_request_body_bytes = 4 * 1024 * 1024;
    cfg.identity.probe_hmac_secret =
        Some(SecretRef::new(format!("file:{}", secret_path.display())));
    cfg.ledger.accept_probe_logs = true;

    let (addr, state, shutdown_tx) = spawn_test_server(cfg, None, None).await?;
    let client = reqwest::Client::new();

    // 1. Batch with 1001 records (> MAX_PROBE_LOG_BATCH_RECORDS = 1000) -> 413
    let oversized_batch = ProbeLogBatch {
        node_id: "edge-test-1".to_string(),
        sent_at: Utc::now(),
        records: (0..1_001)
            .map(|i| ProbeLogRecord {
                ts: Utc::now(),
                service: "svc".to_string(),
                severity: Severity::Ok,
                message: format!("m{i}"),
            })
            .collect(),
    };
    let raw_oversized = serde_json::to_vec(&oversized_batch)?;
    let ts1 = Utc::now().timestamp();
    let nonce1 = "nonce-oversized-batch";
    let sig1 = sign_probe_payload(secret_val.as_bytes(), ts1, nonce1, &raw_oversized)?;
    let resp1 = client
        .post(format!("http://{addr}/api/probe/logs"))
        .header("x-cardo-node", "edge-test-1")
        .header("x-cardo-timestamp", ts1.to_string())
        .header("x-cardo-nonce", nonce1)
        .header("x-cardo-signature", sig1)
        .body(raw_oversized)
        .send()
        .await?;
    assert_eq!(resp1.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
    let body1: serde_json::Value = resp1.json().await?;
    assert_eq!(body1["error"]["code"], "probe_log_batch_too_large");

    // 2. Single record with oversized multi-byte UTF-8 message (> 16 KiB) -> 200 and safely truncated
    let long_utf8_msg = "测".repeat(6_000); // 18,000 bytes
    let utf8_batch = ProbeLogBatch {
        node_id: "edge-test-1".to_string(),
        sent_at: Utc::now(),
        records: vec![ProbeLogRecord {
            ts: Utc::now(),
            service: "svc".to_string(),
            severity: Severity::Warn,
            message: long_utf8_msg,
        }],
    };
    let raw_utf8 = serde_json::to_vec(&utf8_batch)?;
    let ts2 = Utc::now().timestamp();
    let nonce2 = "nonce-utf8-trunc";
    let sig2 = sign_probe_payload(secret_val.as_bytes(), ts2, nonce2, &raw_utf8)?;
    let resp2 = client
        .post(format!("http://{addr}/api/probe/logs"))
        .header("x-cardo-node", "edge-test-1")
        .header("x-cardo-timestamp", ts2.to_string())
        .header("x-cardo-nonce", nonce2)
        .header("x-cardo-signature", sig2)
        .body(raw_utf8)
        .send()
        .await?;
    assert_eq!(resp2.status(), reqwest::StatusCode::OK);

    let logs = state
        .query_merged_logs(&LogQuery {
            source: Some("probe:edge-test-1".to_string()),
            node_id: Some("edge-test-1".to_string()),
            service: None,
            kind: None,
            only_errors: false,
            keyword: None,
            since: None,
            limit: 10,
            workspace_id: None,
        })
        .await?;
    assert_eq!(logs.entries.len(), 1);
    assert!(logs.entries[0].message.len() <= 16 * 1024);
    assert!(logs.entries[0].message.len() >= 16 * 1024 - 3);

    let _ = shutdown_tx.send(());
    Ok(())
}

#[tokio::test]
async fn pulse_shutdown_drains_buffered_events_into_sqlite() -> Result<()> {
    let dir = TempDir::new()?;
    let mut cfg = CardoConfig::default();
    cfg.server.bind_host = "127.0.0.1".to_string();
    cfg.server.data_dir = dir.path().to_path_buf();

    let (_addr, state, shutdown_tx) = spawn_test_server(cfg, None, None).await?;

    for i in 0..25usize {
        state.emit_pulse(StreamEvent {
            ts: Utc::now(),
            req_id: format!("k3-drain-{i}"),
            source: "kernel".to_string(),
            endpoint_id: Some("drain-test".to_string()),
            kind: StreamKind::GatewayPulse,
            severity: Severity::Ok,
            status: Some(200),
            err_class: ErrorClass::None,
            ttft_ms: Some(1),
            total_ms: Some(2),
            bytes: Some(42),
            redacted_summary: format!("drain-event-{i}"),
        });
    }

    // Trigger graceful server + pulse shutdown and wait briefly for Yin flush to finish
    let _ = shutdown_tx.send(());
    state.trigger_pulse_shutdown();

    let mut persisted = 0usize;
    for _ in 0..40 {
        let pulses = state
            .with_store(|s| s.recent_pulses_for_workspace(100, None))
            .await?;
        persisted = pulses
            .iter()
            .filter(|e| e.req_id.starts_with("k3-drain-"))
            .count();
        if persisted == 25 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert_eq!(
        persisted, 25,
        "all 25 buffered pulses must be flushed to SQLite on shutdown"
    );
    Ok(())
}

#[tokio::test]
async fn stream_guard_backpressure_enforces_max_inflight_ceiling_and_recovers() -> Result<()> {
    let dir = TempDir::new()?;
    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.server.max_inflight_streams = 2;

    let (state, _rx) = cardo_kernel::state::KernelState::initialize(cfg, None)?;
    let rt = state.runtime.load();
    assert_eq!(state.active_stream_count(), 0);

    let g1 = state.try_acquire_stream_guard(&rt);
    let g2 = state.try_acquire_stream_guard(&rt);
    assert!(g1.is_some() && g2.is_some());
    assert_eq!(state.active_stream_count(), 2);

    // Saturated: additional stream acquisitions must fail closed immediately.
    for _ in 0..3 {
        assert!(
            state.try_acquire_stream_guard(&rt).is_none(),
            "backpressure ceiling must reject streams above max_inflight_streams"
        );
    }
    assert_eq!(state.active_stream_count(), 2);

    // Dropping one guard immediately restores capacity.
    drop(g1);
    assert_eq!(state.active_stream_count(), 1);
    let g3 = state.try_acquire_stream_guard(&rt);
    assert!(g3.is_some());
    assert_eq!(state.active_stream_count(), 2);

    drop(g2);
    drop(g3);
    assert_eq!(state.active_stream_count(), 0);
    Ok(())
}

#[tokio::test]
async fn upstream_mcp_proxy_times_out_fail_closed_and_cross_tenant_pat_rejected() -> Result<()> {
    use cardo_core::config::{
        AiUpstreamConfig, AuthSchemeRequirement, McpProfileConfig, UpstreamAuthMode,
    };
    use cardo_core::model::EndpointKind;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Start a real TCP listener that accepts connections and intentionally hangs forever.
    let hang_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let hang_addr = hang_listener.local_addr()?;
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_c = Arc::clone(&accepted);
    let hang_task = tokio::spawn(async move {
        while let Ok((_stream, _)) = hang_listener.accept().await {
            accepted_c.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    let dir = TempDir::new()?;
    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.ai_pipe.upstreams.push(AiUpstreamConfig {
        id: "hang-up".to_string(),
        kind: EndpointKind::McpUpstream,
        url: format!("http://{hang_addr}/mcp"),
        auth_mode: UpstreamAuthMode::None,
        auth_header: None,
        auth_secret_ref: None,
        timeout_secs: 1,
        disable_keepalive: false,
    });
    cfg.ai_pipe.mcp_profiles.push(McpProfileConfig {
        id: "hang-prof".to_string(),
        path: "/mcp/hang".to_string(),
        upstream_id: "hang-up".to_string(),
        auth_scheme: AuthSchemeRequirement::None,
        read_only: false,
        allow_tools: vec![],
        deny_tools: vec![],
        write_tool_prefixes: vec![],
        strip_headers: vec![],
        inject_headers: Default::default(),
        max_response_bytes: Some(4096),
        rate_limit_rpm: None,
        resource_name: None,
        scopes: vec![],
    });

    let (addr, _state, shutdown_tx) = spawn_test_server(cfg, None, None).await?;
    let base_url = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .build()?;

    let started = std::time::Instant::now();
    let resp = client
        .post(format!("{base_url}/mcp/hang"))
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }))
        .send()
        .await?;
    let elapsed = started.elapsed();

    assert!(
        accepted.load(Ordering::SeqCst) >= 1,
        "anti-vacuous check: hang upstream must have accepted a real TCP connection"
    );
    assert!(
        resp.status().as_u16() == 502 || resp.status().as_u16() == 504,
        "hanging upstream must fail closed with 502/504, got {}",
        resp.status()
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "upstream timeout must bound latency fail-closed, took {elapsed:?}"
    );

    // Cross-tenant / forged cardo_pat_ targeting nonexistent workspace must fail closed (401/403/404).
    let cross_resp = client
        .post(format!("{base_url}/w/tenant-b/mcp/hang"))
        .header(
            "Authorization",
            "Bearer cardo_pat_forged_cross_tenant_token_0000",
        )
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .send()
        .await?;
    assert!(
        matches!(cross_resp.status().as_u16(), 401 | 403 | 404),
        "forged cross-tenant PAT must fail closed, got {}",
        cross_resp.status()
    );

    hang_task.abort();
    let _ = shutdown_tx.send(());
    Ok(())
}
