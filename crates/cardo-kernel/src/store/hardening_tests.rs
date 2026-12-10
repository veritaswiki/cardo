use super::{
    DEFAULT_WORKSPACE_ID, KernelStore, MAX_STORE_QUERY_LIMIT, MetricPoint, clamp_store_limit,
    escape_like_pattern, format_utc_ts, format_utc_ts_cow, normalize_workspace_id, parse_utc_ts,
};
use cardo_core::model::ProbeHeartbeat;
use chrono::{Duration, TimeZone, Utc};
use rusqlite::params;
use std::borrow::Cow;

fn sample_heartbeat(node_id: &str, workspace_id: Option<&str>) -> ProbeHeartbeat {
    ProbeHeartbeat {
        node_id: node_id.to_string(),
        hostname: format!("{node_id}-host"),
        role: "edge".to_string(),
        tailscale_ip: None,
        cpu_cores: 4,
        cpu_user_pct: 12.5,
        cpu_system_pct: 2.0,
        cpu_steal_pct: 0.1,
        mem_used_mib: 1024,
        mem_total_mib: 4096,
        mem_avail_mib: 3072,
        load_1m: 0.42,
        uptime_secs: 3600,
        rss_kib: Some(24_000),
        disks: Vec::new(),
        services: Vec::new(),
        timestamp: Utc::now(),
        workspace_id: workspace_id.map(str::to_string),
    }
}

#[test]
fn clamp_store_limit_enforces_lower_and_upper_bounds() {
    assert_eq!(clamp_store_limit(0), 1);
    assert_eq!(clamp_store_limit(1), 1);
    assert_eq!(clamp_store_limit(42), 42);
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
fn normalize_workspace_id_trims_and_falls_back_to_default() {
    assert_eq!(normalize_workspace_id(None), DEFAULT_WORKSPACE_ID);
    assert_eq!(normalize_workspace_id(Some("")), DEFAULT_WORKSPACE_ID);
    assert_eq!(
        normalize_workspace_id(Some("   \t\n  ")),
        DEFAULT_WORKSPACE_ID
    );
    assert_eq!(normalize_workspace_id(Some("  ws-alpha  ")), "ws-alpha");
}

#[test]
fn utc_timestamp_format_cow_matches_rfc3339_and_handles_out_of_range_years() {
    let cases = [
        Utc.with_ymd_and_hms(1970, 1, 1, 0, 0, 0).unwrap(),
        Utc.with_ymd_and_hms(2024, 2, 29, 23, 59, 59).unwrap() + Duration::milliseconds(999),
        Utc.with_ymd_and_hms(9999, 12, 31, 23, 59, 59).unwrap() + Duration::milliseconds(5),
    ];
    for ts in cases {
        let mut buf = [0u8; 24];
        let cow = format_utc_ts_cow(ts, &mut buf);
        assert!(matches!(cow, Cow::Borrowed(_)));
        assert_eq!(cow.as_ref(), format_utc_ts(ts));
        assert_eq!(parse_utc_ts(cow.as_ref()), ts);
    }

    let neg_year = Utc.with_ymd_and_hms(-1, 6, 15, 12, 0, 0).unwrap();
    let mut neg_buf = [0u8; 24];
    let neg_cow = format_utc_ts_cow(neg_year, &mut neg_buf);
    assert!(matches!(neg_cow, Cow::Owned(_)));
    assert_eq!(neg_cow.as_ref(), format_utc_ts(neg_year));

    let far_future = Utc.with_ymd_and_hms(10000, 1, 1, 0, 0, 0).unwrap();
    let mut fut_buf = [0u8; 24];
    let fut_cow = format_utc_ts_cow(far_future, &mut fut_buf);
    assert!(matches!(fut_cow, Cow::Owned(_)));
    assert_eq!(fut_cow.as_ref(), format_utc_ts(far_future));

    let before = Utc::now() - Duration::seconds(2);
    let parsed_invalid = parse_utc_ts("not-a-timestamp");
    let after = Utc::now() + Duration::seconds(2);
    assert!(parsed_invalid >= before && parsed_invalid <= after);
}

#[test]
fn escape_like_pattern_escapes_all_wildcards_and_preserves_unicode() {
    assert_eq!(escape_like_pattern(""), "");
    assert_eq!(escape_like_pattern("plain-text"), "plain-text");
    assert_eq!(
        escape_like_pattern(r"100%_retry\path"),
        r"100\%\_retry\\path"
    );
    assert_eq!(escape_like_pattern("%%__\\\\"), r"\%\%\_\_\\\\");
    assert_eq!(escape_like_pattern("中文%_边界"), r"中文\%\_边界");
}

#[test]
fn list_heartbeats_skips_corrupt_json_and_trims_workspace_filter() {
    let dir = tempfile::tempdir().unwrap();
    let store = KernelStore::open(dir.path(), None, 0).unwrap();

    let hb_a = sample_heartbeat("node-a", Some("  ws-team-a "));
    let hb_b = sample_heartbeat("node-b", None);
    let now = Utc::now();
    store.upsert_heartbeat_at(&hb_a, now).unwrap();
    store.upsert_heartbeat_at(&hb_b, now).unwrap();

    {
        let conn = store.lock_conn();
        conn.execute(
            "INSERT INTO probe_heartbeats (node_id, payload, updated_at, workspace_id)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                "node-corrupt",
                "{invalid-json",
                format_utc_ts(now),
                "ws-team-a"
            ],
        )
        .unwrap();
    }

    let ws_a = store.list_heartbeats(Some("  ws-team-a  ")).unwrap();
    assert_eq!(ws_a.len(), 1);
    assert!(ws_a.contains_key("node-a"));

    let all = store.list_heartbeats(Some("   ")).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(
        all.get("node-b")
            .and_then(|(hb, _)| hb.workspace_id.as_deref()),
        Some(DEFAULT_WORKSPACE_ID)
    );
}

#[test]
fn recent_metrics_clamps_out_of_range_and_negative_sqlite_columns() {
    let dir = tempfile::tempdir().unwrap();
    let store = KernelStore::open(dir.path(), None, 0).unwrap();
    let ts = Utc.with_ymd_and_hms(2026, 5, 1, 10, 0, 0).unwrap();

    {
        let conn = store.lock_conn();
        conn.execute(
            "INSERT INTO metrics_history
             (ts, node_id, cpu_user_pct, cpu_steal_pct, mem_used_mib, mem_total_mib,
              root_disk_pct, active_streams, dropped_events, rss_kib)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                format_utc_ts(ts),
                "node-neg",
                Some(10.0_f64),
                Some(1.0_f64),
                Some(-5_i64),
                Some(-10_i64),
                Some(250_i64),
                -3_i64,
                -9_i64,
                Some(-1_i64),
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO metrics_history
             (ts, node_id, cpu_user_pct, cpu_steal_pct, mem_used_mib, mem_total_mib,
              root_disk_pct, active_streams, dropped_events, rss_kib)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                format_utc_ts(ts + Duration::seconds(1)),
                "node-low",
                Some(5.0_f64),
                None::<f64>,
                Some(512_i64),
                Some(2048_i64),
                Some(-20_i64),
                2_i64,
                7_i64,
                Some(128_i64),
            ],
        )
        .unwrap();
    }

    let pts = store.recent_metrics(10).unwrap();
    assert_eq!(pts.len(), 2);
    assert_eq!(pts[0].node_id, "node-neg");
    assert_eq!(pts[0].mem_used_mib, None);
    assert_eq!(pts[0].mem_total_mib, None);
    assert_eq!(pts[0].root_disk_pct, Some(100));
    assert_eq!(pts[0].active_streams, 0);
    assert_eq!(pts[0].dropped_events, 0);
    assert_eq!(pts[0].rss_kib, None);

    assert_eq!(pts[1].node_id, "node-low");
    assert_eq!(pts[1].root_disk_pct, Some(0));
    assert_eq!(pts[1].active_streams, 2);
    assert_eq!(pts[1].dropped_events, 7);
}

#[test]
fn prune_expired_defaults_zero_retention_to_seven_days_and_cleans_auth_tables() {
    let dir = tempfile::tempdir().unwrap();
    let store = KernelStore::open(dir.path(), None, 0).unwrap();
    let now = Utc.with_ymd_and_hms(2026, 6, 10, 12, 0, 0).unwrap();
    let exact_cutoff = now - Duration::days(7);
    let expired_ts = exact_cutoff - Duration::milliseconds(1);

    let expired_pt = MetricPoint {
        ts: expired_ts,
        node_id: "old".to_string(),
        cpu_user_pct: Some(1.0),
        cpu_steal_pct: None,
        mem_used_mib: None,
        mem_total_mib: None,
        root_disk_pct: None,
        active_streams: 0,
        dropped_events: 0,
        rss_kib: None,
    };
    let boundary_pt = MetricPoint {
        ts: exact_cutoff,
        node_id: "boundary".to_string(),
        ..expired_pt.clone()
    };
    store.insert_metric_point(&expired_pt).unwrap();
    store.insert_metric_point(&boundary_pt).unwrap();

    {
        let conn = store.lock_conn();
        conn.execute(
            "INSERT INTO users (id, username, display_name, created_at, updated_at)
             VALUES ('u1', 'op1', 'Op 1', ?1, ?1)",
            params![format_utc_ts(now)],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO user_sessions (id, token_hash, user_id, expires_at, created_at, last_seen_at)
             VALUES ('s-exp', 'h1', 'u1', ?1, ?2, ?2), ('s-ok', 'h2', 'u1', ?3, ?2, ?2)",
            params![
                format_utc_ts(now - Duration::seconds(1)),
                format_utc_ts(now),
                format_utc_ts(now + Duration::seconds(60)),
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO oauth_login_states (state, provider, pkce_verifier, redirect_to, expires_at)
             VALUES ('st-exp', 'github', 'v1', '/', ?1), ('st-ok', 'github', 'v2', '/', ?2)",
            params![
                format_utc_ts(now - Duration::seconds(1)),
                format_utc_ts(now + Duration::seconds(60)),
            ],
        )
        .unwrap();
    }

    let (del_logs, del_metrics) = store.prune_expired(now).unwrap();
    assert_eq!(del_logs, 0);
    assert_eq!(del_metrics, 1);

    let remaining = store.recent_metrics(10).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].node_id, "boundary");

    let conn = store.lock_read_conn();
    let sess_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM user_sessions", [], |r| r.get(0))
        .unwrap();
    let oauth_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM oauth_login_states", [], |r| r.get(0))
        .unwrap();
    assert_eq!(sess_count, 1);
    assert_eq!(oauth_count, 1);
}
