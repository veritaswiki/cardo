use super::make_stream_event;
use crate::store::*;
use cardo_core::crypto::ensure_dir_0700;
use cardo_core::model::{ErrorClass, LogQuery, ProbeHeartbeat, Severity, StreamEvent};
use chrono::{Duration, Utc};
use rusqlite::{Connection, params};

#[test]
fn insert_pulses_batch_and_nocase_source_boundaries_and_loose_scan_work() {
    let tmp = tempfile::tempdir().unwrap();
    let store = KernelStore::open(&tmp.path().join("data"), None, 7).unwrap();
    let now = Utc::now();
    let secret = ["sk", "-", "batchsecretvalue1234567890"].concat();

    let make_ev = |idx: i64, source: &str, is_err: bool, msg: String| -> StreamEvent {
        make_stream_event(
            now + Duration::milliseconds(idx),
            format!("req-batch-{idx}"),
            source,
            Some("ep-1"),
            if is_err { Severity::Warn } else { Severity::Ok },
            Some(if is_err { 403 } else { 200 }),
            if is_err {
                ErrorClass::PolicyBlocked
            } else {
                ErrorClass::None
            },
            msg,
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

    assert_eq!(
        store
            .insert_pulses_batch_for_node(&[], Some("hub-1"))
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .insert_pulses_batch_for_node(&batch, Some("hub-1"))
            .unwrap(),
        7
    );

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

    let mut ts_buf = [0u8; 24];
    assert_eq!(
        format_utc_ts_cow(now, &mut ts_buf).as_ref(),
        format_utc_ts(now)
    );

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
            tailscale_ip: Some("192.0.2.55".to_string()),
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

    assert_eq!(store.list_heartbeats(Some("default")).unwrap().len(), 1);
    assert!(
        store
            .list_heartbeats(Some("ws_isolated"))
            .unwrap()
            .is_empty()
    );

    store
        .insert_pulse(
            &make_stream_event(
                Utc::now(),
                "req-ws-1",
                "ai_pipe:ws",
                Some("ws-ep"),
                Severity::Ok,
                Some(200),
                ErrorClass::None,
                "tenant scoped event",
            ),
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
                &make_stream_event(
                    Utc::now(),
                    format!("req-limit-{i}"),
                    "kernel:limit",
                    Some("ep-limit"),
                    Severity::Ok,
                    Some(200),
                    ErrorClass::None,
                    format!("limit boundary event {i}"),
                ),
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
                &make_stream_event(
                    Utc::now(),
                    format!("req-like-{idx}"),
                    "kernel:like",
                    None,
                    Severity::Warn,
                    Some(200),
                    ErrorClass::None,
                    *summary,
                ),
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
fn normalize_workspace_id_and_clamp_store_limit_boundaries() {
    assert_eq!(normalize_workspace_id(None), DEFAULT_WORKSPACE_ID);
    assert_eq!(normalize_workspace_id(Some("")), DEFAULT_WORKSPACE_ID);
    assert_eq!(
        normalize_workspace_id(Some("   \t\n ")),
        DEFAULT_WORKSPACE_ID
    );
    assert_eq!(normalize_workspace_id(Some("  ws_prod  ")), "ws_prod");

    assert_eq!(clamp_store_limit(0), 1);
    assert_eq!(clamp_store_limit(1), 1);
    assert_eq!(
        clamp_store_limit(MAX_STORE_QUERY_LIMIT),
        MAX_STORE_QUERY_LIMIT as i64
    );
    assert_eq!(
        clamp_store_limit(MAX_STORE_QUERY_LIMIT + 1),
        MAX_STORE_QUERY_LIMIT as i64
    );
    assert_eq!(clamp_store_limit(usize::MAX), MAX_STORE_QUERY_LIMIT as i64);
}

#[test]
fn escape_like_pattern_handles_wildcards_backslashes_and_unicode() {
    assert_eq!(escape_like_pattern(""), "");
    assert_eq!(escape_like_pattern("plain"), "plain");
    assert_eq!(escape_like_pattern(r"a%b_c\d"), r"a\%b\_c\\d");
    assert_eq!(escape_like_pattern("100%_🚀\\end"), r"100\%\_🚀\\end");
}

#[test]
fn parse_utc_ts_and_format_utc_ts_cow_handle_malformed_and_valid_inputs() {
    let now = Utc::now();
    let formatted = format_utc_ts(now);
    let mut buf = [0u8; 24];
    assert_eq!(format_utc_ts_cow(now, &mut buf).as_ref(), formatted);
    let parsed = parse_utc_ts(&formatted);
    assert_eq!(parsed.timestamp_millis(), now.timestamp_millis());

    let before = Utc::now() - Duration::seconds(5);
    let fallback = parse_utc_ts("not-a-valid-timestamp");
    assert!(fallback >= before);
}
