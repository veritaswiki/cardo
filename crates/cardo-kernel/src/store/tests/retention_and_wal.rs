use super::{make_metric_point, make_stream_event};
use crate::store::*;
use cardo_core::crypto::verify_mode_0600;
use cardo_core::model::{ErrorClass, LogQuery, Severity};
use chrono::{Duration, Utc};
use rusqlite::params;
use std::path::PathBuf;
use std::sync::Arc;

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
                &make_stream_event(
                    now + Duration::milliseconds(i as i64),
                    format!("req-wal-{i}"),
                    "kernel:wal",
                    Some("ep-wal"),
                    Severity::Ok,
                    Some(200),
                    ErrorClass::None,
                    format!("wal cleanup pulse {i}"),
                ),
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

    store
        .insert_pulse(
            &make_stream_event(
                cutoff - Duration::seconds(1),
                "req-expired",
                "kernel:prune",
                Some("ep-prune"),
                Severity::Ok,
                Some(200),
                ErrorClass::None,
                "prune event req-expired",
            ),
            Some("hub-1"),
            Some("default"),
        )
        .unwrap();
    store
        .insert_pulse(
            &make_stream_event(
                cutoff,
                "req-boundary",
                "kernel:prune",
                Some("ep-prune"),
                Severity::Ok,
                Some(200),
                ErrorClass::None,
                "prune event req-boundary",
            ),
            Some("hub-1"),
            Some("default"),
        )
        .unwrap();
    store
        .insert_pulse(
            &make_stream_event(
                now,
                "req-active",
                "kernel:prune",
                Some("ep-prune"),
                Severity::Ok,
                Some(200),
                ErrorClass::None,
                "prune event req-active",
            ),
            Some("hub-1"),
            Some("default"),
        )
        .unwrap();

    store
        .insert_metric_point(&make_metric_point(
            cutoff - Duration::seconds(1),
            "node-expired",
            1,
            0,
        ))
        .unwrap();
    store
        .insert_metric_point(&make_metric_point(cutoff, "node-boundary", 1, 0))
        .unwrap();
    store
        .insert_metric_point(&make_metric_point(now, "node-active", 1, 0))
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

#[test]
fn open_with_zero_retention_uses_default_seven_day_window() {
    let dir = tempfile::tempdir().unwrap();
    let store = KernelStore::open(dir.path(), None, 0).unwrap();
    let now = Utc::now();

    store
        .insert_metric_point(&make_metric_point(
            now - Duration::days(8),
            "node-old",
            0,
            0,
        ))
        .unwrap();
    store
        .insert_metric_point(&make_metric_point(
            now - Duration::days(6),
            "node-fresh",
            1,
            0,
        ))
        .unwrap();

    let (_logs, metrics) = store.prune_expired(now).unwrap();
    assert_eq!(metrics, 1);
    let remaining = store.recent_metrics(10).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].node_id, "node-fresh");
}

#[test]
fn concurrent_readers_and_writers_preserve_isolation_and_counts() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KernelStore::open(dir.path(), None, 7).unwrap());
    let now = Utc::now();

    let mut handles = Vec::new();
    for worker in 0..4usize {
        let store_cloned = Arc::clone(&store);
        handles.push(std::thread::spawn(move || {
            let ws = format!("ws_worker_{worker}");
            for idx in 0..10i64 {
                store_cloned
                    .insert_pulse(
                        &make_stream_event(
                            now + Duration::milliseconds(idx),
                            format!("req-{worker}-{idx}"),
                            "kernel:concurrent",
                            Some("ep-c"),
                            Severity::Ok,
                            Some(200),
                            ErrorClass::None,
                            format!("msg {worker}-{idx}"),
                        ),
                        Some("hub-1"),
                        Some(&ws),
                    )
                    .unwrap();
                let res = store_cloned
                    .query_logs(
                        &LogQuery {
                            workspace_id: Some(ws.clone()),
                            ..LogQuery::default()
                        },
                        50,
                    )
                    .unwrap();
                assert!(res.total_matched >= 1);
            }
        }));
    }

    for handle in handles {
        handle.join().unwrap();
    }

    for worker in 0..4usize {
        let ws = format!("ws_worker_{worker}");
        let res = store
            .query_logs(
                &LogQuery {
                    workspace_id: Some(ws),
                    ..LogQuery::default()
                },
                50,
            )
            .unwrap();
        assert_eq!(res.total_matched, 10);
    }
}
