use super::*;
use cardo_core::crypto::verify_mode_0600;
use cardo_core::model::ProbeLogRecord;
use cardo_core::model::{ErrorClass, LogQuery, ProbeLogBatch, Severity, StreamEvent, StreamKind};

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
        .insert_metric_point(&MetricPoint {
            ts: now - Duration::days(8),
            node_id: "hub-local".into(),
            cpu_user_pct: Some(50.0),
            cpu_steal_pct: Some(1.0),
            mem_used_mib: Some(256),
            mem_total_mib: Some(1024),
            root_disk_pct: Some(40),
            active_streams: 0,
            dropped_events: 0,
            rss_kib: Some(16000),
        })
        .unwrap();
    store
        .insert_metric_point(&MetricPoint {
            ts: now,
            node_id: "hub-local".into(),
            cpu_user_pct: Some(10.0),
            cpu_steal_pct: Some(0.5),
            mem_used_mib: Some(300),
            mem_total_mib: Some(1024),
            root_disk_pct: Some(42),
            active_streams: 2,
            dropped_events: 1,
            rss_kib: Some(18000),
        })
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

    // Source prefix matching (`probe` matches `probe:edge-1`), case-insensitive + LIKE wildcard escape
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

    // Escaped LIKE: `%` and `_` are NOT wildcards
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

    // Pulses store local node_id and are searchable by req_id
    store
        .insert_stream_event(
            &StreamEvent {
                ts: now,
                req_id: "req-pulse-42".into(),
                source: "ai_pipe:nmem".into(),
                endpoint_id: Some("nmem-local".into()),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Ok,
                status: Some(200),
                err_class: ErrorClass::None,
                ttft_ms: Some(5),
                total_ms: Some(10),
                bytes: Some(64),
                redacted_summary: "POST /mcp/nmem/ro -> 200".into(),
            },
            Some("hub-local"),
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

    // Config snapshot stack prevents infinite A <-> B rollback ping-pong
    store
        .record_config_snapshot("sha-a", "startup", None, "boot", "version: 1")
        .unwrap();
    assert!(
        store
            .latest_previous_config_yaml("sha-a")
            .unwrap()
            .is_none()
    );
    store
        .record_config_snapshot("sha-b", "apply_plan", Some("plan_1"), "v2", "version: 2")
        .unwrap();
    assert_eq!(
        store
            .latest_previous_config_yaml("sha-b")
            .unwrap()
            .map(|(s, _)| s),
        Some("sha-a".to_string())
    );
    store
        .record_config_snapshot("sha-a", "rollback", None, "rb", "version: 1")
        .unwrap();
    assert!(
        store
            .latest_previous_config_yaml("sha-a")
            .unwrap()
            .is_none()
    );
}

#[test]
fn insert_pulses_batch_and_nocase_source_boundaries_and_loose_scan_work() {
    let tmp = tempfile::tempdir().unwrap();
    let store = KernelStore::open(&tmp.path().join("data"), None, 7).unwrap();
    let now = Utc::now();
    let secret = ["sk", "-", "batchsecretvalue1234567890"].concat();

    let make_ev = |idx: i64, source: &str, is_err: bool, msg: String| {
        (
            StreamEvent {
                ts: now + Duration::milliseconds(idx),
                req_id: format!("req-batch-{idx}"),
                source: source.to_string(),
                endpoint_id: Some("ep-1".to_string()),
                kind: StreamKind::GatewayPulse,
                severity: if is_err { Severity::Warn } else { Severity::Ok },
                status: Some(if is_err { 403 } else { 200 }),
                err_class: if is_err {
                    ErrorClass::PolicyBlocked
                } else {
                    ErrorClass::None
                },
                ttft_ms: Some(1),
                total_ms: Some(2),
                bytes: Some(64),
                redacted_summary: msg,
            },
            Some("hub-1".to_string()),
        )
    };

    let batch = vec![
        make_ev(1, "ai_pipe", true, format!("exact source secret={secret}")),
        make_ev(
            2,
            "AI_PIPE:nmem",
            true,
            "prefix match uppercase".to_string(),
        ),
        make_ev(3, "ai_pipe:models", false, "ok pulse".to_string()),
        make_ev(
            4,
            "ai_pipe2:other",
            true,
            "must not match ai_pipe".to_string(),
        ),
        make_ev(
            5,
            "ai_pipe_extra",
            true,
            "must not match ai_pipe".to_string(),
        ),
        make_ev(
            6,
            "100%_src:sub",
            true,
            "literal wildcard chars".to_string(),
        ),
        make_ev(
            7,
            "100XXsrc:sub",
            true,
            "must not match 100%_src".to_string(),
        ),
    ];

    assert_eq!(store.insert_pulses_batch(&[]).unwrap(), 0);
    assert_eq!(store.insert_pulses_batch(&batch).unwrap(), 7);

    let res = store
        .query_logs(
            &LogQuery {
                source: Some("ai_pipe".to_string()),
                only_errors: true,
                limit: 50,
                ..LogQuery::default()
            },
            100,
        )
        .unwrap();
    assert_eq!(res.total_matched, 2);
    assert_eq!(res.entries.len(), 2);
    assert!(res.entries.iter().all(|e| !e.message.contains(&secret)));
    assert_eq!(res.available_sources.len(), 7);

    let lit_res = store
        .query_logs(
            &LogQuery {
                source: Some("100%_src".to_string()),
                only_errors: true,
                limit: 50,
                ..LogQuery::default()
            },
            100,
        )
        .unwrap();
    assert_eq!(lit_res.total_matched, 1);
    assert_eq!(lit_res.entries[0].source, "100%_src:sub");

    // Verify zero-alloc stack timestamp formatter matches chrono RFC-3339 millis bit-for-bit.
    let mut ts_buf = [0u8; 24];
    assert_eq!(
        format_utc_ts_cow(now, &mut ts_buf).as_ref(),
        format_utc_ts(now)
    );

    // Verify SQLite uses the partial `idx_stream_logs_err_ts` index (zero temp B-tree)
    // for only_errors + source queries.
    let read_conn = store.lock_read_conn();
    let plan_lines: Vec<String> = read_conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT id FROM stream_logs INDEXED BY idx_stream_logs_err_ts
                 WHERE (source COLLATE NOCASE = ?1 OR (source COLLATE NOCASE >= ?2 AND source COLLATE NOCASE < ?3))
                   AND is_error = 1
                 ORDER BY ts DESC, id DESC
                 LIMIT 200",
            )
            .unwrap()
            .query_map(params!["ai_pipe", "ai_pipe:", "ai_pipe;"], |r| {
                r.get::<_, String>(3)
            })
            .unwrap()
            .filter_map(std::result::Result::ok)
            .collect();
    let plan_joined = plan_lines.join(" | ");
    assert!(
        plan_joined.contains("idx_stream_logs_err_ts") && !plan_joined.contains("TEMP B-TREE"),
        "expected ordered idx_stream_logs_err_ts without temp B-tree, got: {plan_joined}"
    );
}

#[test]
fn v020_sqlite_database_upgrades_additively_with_workspace_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("legacy-v020");
    ensure_dir_0700(&data_dir).unwrap();
    let db_path = data_dir.join("cardo.db");

    // Create a pre-v0.3.0 schema lacking `workspace_id` and all 8 multi-tenant tables.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE probe_heartbeats (
                     node_id TEXT PRIMARY KEY,
                     payload TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE TABLE metrics_history (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     ts TEXT NOT NULL,
                     node_id TEXT NOT NULL,
                     cpu_user_pct REAL,
                     cpu_steal_pct REAL,
                     mem_used_mib INTEGER,
                     mem_total_mib INTEGER,
                     root_disk_pct INTEGER,
                     active_streams INTEGER NOT NULL DEFAULT 0,
                     dropped_events INTEGER NOT NULL DEFAULT 0,
                     rss_kib INTEGER
                 );
                 CREATE TABLE stream_logs (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     ts TEXT NOT NULL,
                     req_id TEXT,
                     source TEXT NOT NULL,
                     node_id TEXT,
                     service TEXT,
                     kind TEXT NOT NULL,
                     severity TEXT NOT NULL,
                     status INTEGER,
                     err_class TEXT NOT NULL,
                     ttft_ms INTEGER,
                     total_ms INTEGER,
                     bytes INTEGER,
                     message TEXT NOT NULL
                 );
                 CREATE TABLE config_snapshots (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     created_at TEXT NOT NULL,
                     sha256 TEXT NOT NULL,
                     action TEXT NOT NULL,
                     plan_id TEXT,
                     summary TEXT NOT NULL,
                     yaml_content TEXT NOT NULL
                 );",
        )
        .unwrap();
        let now_str = format_utc_ts(Utc::now());
        conn.execute(
                "INSERT INTO stream_logs
                 (ts, req_id, source, node_id, service, kind, severity, status, err_class, message)
                 VALUES (?1, 'req-legacy-1', 'ai_pipe:legacy', 'hub-1', 'ep-1', 'gateway_pulse', 'ok', 200, 'none', 'legacy v0.2.0 log')",
                params![now_str],
            )
            .unwrap();
        let hb = ProbeHeartbeat {
            node_id: "legacy-node".to_string(),
            hostname: "legacy-node".to_string(),
            role: "relay".to_string(),
            tailscale_ip: Some("100.64.0.55".to_string()),
            cpu_cores: 2,
            cpu_user_pct: 3.0,
            cpu_system_pct: 1.0,
            cpu_steal_pct: 0.0,
            mem_used_mib: 100,
            mem_total_mib: 512,
            mem_avail_mib: 412,
            load_1m: 0.1,
            uptime_secs: 600,
            rss_kib: Some(4096),
            disks: Vec::new(),
            services: Vec::new(),
            timestamp: Utc::now(),
            workspace_id: None,
        };
        conn.execute(
            "INSERT INTO probe_heartbeats (node_id, payload, updated_at) VALUES (?1, ?2, ?3)",
            params![hb.node_id, serde_json::to_string(&hb).unwrap(), now_str],
        )
        .unwrap();
    }

    // Open with v0.3.0 KernelStore: must migrate cleanly without losing rows.
    let store = KernelStore::open(&data_dir, None, 7).unwrap();
    let default_logs = store
        .query_logs(
            &LogQuery {
                workspace_id: Some("default".to_string()),
                ..LogQuery::default()
            },
            50,
        )
        .unwrap();
    assert_eq!(default_logs.total_matched, 1);
    assert_eq!(default_logs.entries[0].message, "legacy v0.2.0 log");
    assert_eq!(
        default_logs.entries[0].workspace_id.as_deref(),
        Some("default")
    );

    // Tenant workspace query MUST NOT see legacy default rows.
    let tenant_logs = store
        .query_logs(
            &LogQuery {
                workspace_id: Some("ws_isolated".to_string()),
                ..LogQuery::default()
            },
            50,
        )
        .unwrap();
    assert_eq!(tenant_logs.total_matched, 0);
    assert!(tenant_logs.available_sources.is_empty());

    // Legacy heartbeat defaults to 'default' workspace and is invisible to other workspaces.
    assert_eq!(store.list_heartbeats(Some("default")).unwrap().len(), 1);
    assert!(
        store
            .list_heartbeats(Some("ws_isolated"))
            .unwrap()
            .is_empty()
    );

    // Tenant pulse insert stays isolated to its workspace.
    store
        .insert_pulse(
            &StreamEvent {
                ts: Utc::now(),
                req_id: "req-ws-1".to_string(),
                source: "ai_pipe:ws".to_string(),
                endpoint_id: Some("ws-ep".to_string()),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Ok,
                status: Some(200),
                err_class: ErrorClass::None,
                ttft_ms: Some(1),
                total_ms: Some(2),
                bytes: Some(32),
                redacted_summary: "tenant scoped event".to_string(),
            },
            Some("hub-1"),
            Some("ws_isolated"),
        )
        .unwrap();
    let tenant_logs_after = store
        .query_logs(
            &LogQuery {
                workspace_id: Some("ws_isolated".to_string()),
                ..LogQuery::default()
            },
            50,
        )
        .unwrap();
    assert_eq!(tenant_logs_after.total_matched, 1);
    assert_eq!(tenant_logs_after.available_sources, vec!["ai_pipe:ws"]);
    let default_logs_after = store
        .query_logs(
            &LogQuery {
                workspace_id: Some("default".to_string()),
                ..LogQuery::default()
            },
            50,
        )
        .unwrap();
    assert_eq!(default_logs_after.total_matched, 1);
}

#[test]
fn query_logs_clamps_extreme_sqlite_limit_bounds_without_overflow() {
    let dir = tempfile::tempdir().unwrap();
    let store = KernelStore::open(dir.path(), None, 7).unwrap();

    for i in 0..3u64 {
        store
            .insert_pulse(
                &StreamEvent {
                    ts: Utc::now(),
                    req_id: format!("req-limit-{i}"),
                    source: "kernel:limit".to_string(),
                    endpoint_id: Some("ep-limit".to_string()),
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Ok,
                    status: Some(200),
                    err_class: ErrorClass::None,
                    ttft_ms: Some(1),
                    total_ms: Some(2),
                    bytes: Some(16),
                    redacted_summary: format!("limit boundary event {i}"),
                },
                Some("hub-1"),
                Some("default"),
            )
            .unwrap();
    }

    for &(query_limit, max_limit) in &[
        (0usize, 0usize),
        (0usize, 50usize),
        (1usize, 1usize),
        (usize::MAX, 50usize),
        (50usize, usize::MAX),
        (i64::MAX as usize, usize::MAX),
        (usize::MAX, usize::MAX),
    ] {
        let resp = store
            .query_logs(
                &LogQuery {
                    limit: query_limit,
                    ..LogQuery::default()
                },
                max_limit,
            )
            .unwrap();
        assert_eq!(resp.total_matched, 3);
        assert!(resp.entries.len() <= 3);
    }
}

#[test]
fn query_logs_escapes_like_wildcards_and_enforces_workspace_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let store = KernelStore::open(dir.path(), None, 7).unwrap();

    let events = [
        ("ws_alpha", "100%_match_only"),
        ("ws_alpha", "1000Xmatch_not_wildcard"),
        ("ws_beta", "100%_match_only"),
    ];
    for (idx, (ws, summary)) in events.iter().enumerate() {
        store
            .insert_pulse(
                &StreamEvent {
                    ts: Utc::now(),
                    req_id: format!("req-like-{idx}"),
                    source: "kernel:like".to_string(),
                    endpoint_id: None,
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Warn,
                    status: Some(200),
                    err_class: ErrorClass::None,
                    ttft_ms: Some(1),
                    total_ms: Some(2),
                    bytes: Some(12),
                    redacted_summary: (*summary).to_string(),
                },
                Some("hub-1"),
                Some(ws),
            )
            .unwrap();
    }

    let resp = store
        .query_logs(
            &LogQuery {
                workspace_id: Some("ws_alpha".to_string()),
                keyword: Some("100%_match".to_string()),
                ..LogQuery::default()
            },
            50,
        )
        .unwrap();
    assert_eq!(resp.total_matched, 1);
    assert_eq!(resp.entries.len(), 1);
    assert_eq!(resp.entries[0].message, "100%_match_only");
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

#[test]
fn drop_cleans_up_wal_natively_and_enforces_0600_sidecar_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("wal-drop");
    let store = KernelStore::open(&data_dir, None, 7).unwrap();
    let db_path = store.db_path().to_path_buf();
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = PathBuf::from(wal_os);
    let mut shm_os = db_path.as_os_str().to_os_string();
    shm_os.push("-shm");
    let shm_path = PathBuf::from(shm_os);

    let now = Utc::now();
    for i in 0..5u64 {
        store
            .insert_pulse(
                &StreamEvent {
                    ts: now + Duration::milliseconds(i as i64),
                    req_id: format!("req-wal-{i}"),
                    source: "kernel:wal".to_string(),
                    endpoint_id: Some("ep-wal".to_string()),
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Ok,
                    status: Some(200),
                    err_class: ErrorClass::None,
                    ttft_ms: Some(1),
                    total_ms: Some(2),
                    bytes: Some(32),
                    redacted_summary: format!("wal cleanup pulse {i}"),
                },
                Some("hub-1"),
                Some("default"),
            )
            .unwrap();
    }

    verify_mode_0600(&db_path).unwrap();
    if wal_path.exists() {
        verify_mode_0600(&wal_path).unwrap();
    }
    if shm_path.exists() {
        verify_mode_0600(&shm_path).unwrap();
    }

    drop(store);

    let wal_cleaned = !wal_path.exists()
        || std::fs::metadata(&wal_path)
            .map(|m| m.len() == 0)
            .unwrap_or(false);
    assert!(
        wal_cleaned,
        "expected WAL to be removed or 0 bytes after KernelStore drop"
    );

    let reopened = KernelStore::open(&data_dir, None, 7).unwrap();
    let logs = reopened
        .query_logs(
            &LogQuery {
                source: Some("kernel:wal".to_string()),
                ..LogQuery::default()
            },
            50,
        )
        .unwrap();
    assert_eq!(logs.total_matched, 5);
}

#[test]
fn prune_expired_atomically_cleans_all_four_tables_and_preserves_unexpired_rows() {
    let dir = tempfile::tempdir().unwrap();
    let store = KernelStore::open(dir.path(), None, 7).unwrap();
    let now = Utc::now();
    let cutoff = now - Duration::days(7);

    let make_event = |ts: DateTime<Utc>, req_id: &str| StreamEvent {
        ts,
        req_id: req_id.to_string(),
        source: "kernel:prune".to_string(),
        endpoint_id: Some("ep-prune".to_string()),
        kind: StreamKind::GatewayPulse,
        severity: Severity::Ok,
        status: Some(200),
        err_class: ErrorClass::None,
        ttft_ms: Some(1),
        total_ms: Some(2),
        bytes: Some(16),
        redacted_summary: format!("prune event {req_id}"),
    };
    store
        .insert_pulse(
            &make_event(cutoff - Duration::seconds(1), "req-expired"),
            Some("hub-1"),
            Some("default"),
        )
        .unwrap();
    store
        .insert_pulse(
            &make_event(cutoff, "req-boundary"),
            Some("hub-1"),
            Some("default"),
        )
        .unwrap();
    store
        .insert_pulse(
            &make_event(now, "req-active"),
            Some("hub-1"),
            Some("default"),
        )
        .unwrap();

    let make_metric = |ts: DateTime<Utc>, node_id: &str| MetricPoint {
        ts,
        node_id: node_id.to_string(),
        cpu_user_pct: Some(5.0),
        cpu_steal_pct: Some(0.1),
        mem_used_mib: Some(128),
        mem_total_mib: Some(1024),
        root_disk_pct: Some(20),
        active_streams: 1,
        dropped_events: 0,
        rss_kib: Some(8192),
    };
    store
        .insert_metric_point(&make_metric(cutoff - Duration::seconds(1), "node-expired"))
        .unwrap();
    store
        .insert_metric_point(&make_metric(cutoff, "node-boundary"))
        .unwrap();
    store
        .insert_metric_point(&make_metric(now, "node-active"))
        .unwrap();

    let (user, _active_session_id) = store
        .register_operator_user(RegisterUserParams {
            username: "prune-op",
            email: Some("prune-op@example.com"),
            display_name: "Prune Operator",
            password_hash: "argon2-test-hash",
            registration_mode: cardo_core::config::RegistrationMode::Open,
            session_token_hash: "hash-active-session",
            user_agent: Some("cardo-test/1.0"),
            session_ttl_hours: 24,
        })
        .unwrap();

    {
        let conn = store.lock_conn();
        let now_str = format_utc_ts(now);
        let expired_str = format_utc_ts(now - Duration::seconds(1));
        let future_str = format_utc_ts(now + Duration::minutes(10));

        conn.execute(
            "INSERT INTO oauth_login_states (state, provider, pkce_verifier, redirect_to, expires_at)
             VALUES (?1, 'github', 'v-exp', '/', ?2)",
            params!["state-expired", expired_str],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO oauth_login_states (state, provider, pkce_verifier, redirect_to, expires_at)
             VALUES (?1, 'github', 'v-bnd', '/', ?2)",
            params!["state-boundary", now_str],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO oauth_login_states (state, provider, pkce_verifier, redirect_to, expires_at)
             VALUES (?1, 'github', 'v-act', '/', ?2)",
            params!["state-active", future_str],
        )
        .unwrap();

        conn.execute(
            "INSERT INTO user_sessions (id, token_hash, user_id, user_agent, expires_at, created_at, last_seen_at)
             VALUES ('sid-expired', 'hash-expired-session', ?1, 'cardo-test/1.0', ?2, ?3, ?3)",
            params![user.id, expired_str, now_str],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO user_sessions (id, token_hash, user_id, user_agent, expires_at, created_at, last_seen_at)
             VALUES ('sid-boundary', 'hash-boundary-session', ?1, 'cardo-test/1.0', ?2, ?2, ?2)",
            params![user.id, now_str],
        )
        .unwrap();
    }

    let (deleted_logs, deleted_metrics) = store.prune_expired(now).unwrap();
    assert_eq!(deleted_logs, 1);
    assert_eq!(deleted_metrics, 1);

    let remaining_logs = store
        .query_logs(
            &LogQuery {
                source: Some("kernel:prune".to_string()),
                ..LogQuery::default()
            },
            20,
        )
        .unwrap();
    assert_eq!(remaining_logs.total_matched, 2);
    assert!(
        remaining_logs
            .entries
            .iter()
            .all(|e| e.req_id.as_deref() != Some("req-expired"))
    );

    let remaining_metrics = store.recent_metrics(20).unwrap();
    assert_eq!(remaining_metrics.len(), 2);
    assert!(
        remaining_metrics
            .iter()
            .all(|m| m.node_id != "node-expired")
    );

    {
        let read_conn = store.lock_read_conn();
        let oauth_states: Vec<String> = read_conn
            .prepare("SELECT state FROM oauth_login_states ORDER BY state ASC")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .filter_map(std::result::Result::ok)
            .collect();
        assert_eq!(oauth_states, vec!["state-active", "state-boundary"]);

        let session_hashes: Vec<String> = read_conn
            .prepare("SELECT token_hash FROM user_sessions ORDER BY token_hash ASC")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .filter_map(std::result::Result::ok)
            .collect();
        assert_eq!(
            session_hashes,
            vec!["hash-active-session", "hash-boundary-session"]
        );
    }

    assert!(
        store
            .resolve_user_session("hash-active-session")
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .resolve_user_session("hash-expired-session")
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .consume_oauth_login_state("state-active", "github")
            .unwrap()
            .is_some()
    );
}
