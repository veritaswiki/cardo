use cardo_core::crypto::{ReplayGuard, write_file_0600};
use cardo_core::exec::run_cmd_with_allowlist;
use cardo_core::model::{ProbeHeartbeat, ProbeLogBatch};
use cardo_probe::{
    IncrementalLogTailer, LogFileSpec, build_probe_http_client, push_probe_cycle,
    resolve_hmac_secret, send_signed_json,
};
use chrono::Utc;
use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Default)]
struct MockHubConfig {
    fail_logs_count: AtomicUsize,
    fail_hb_count: AtomicUsize,
    oversized_response_bytes: AtomicUsize,
}

async fn handle_http_conn(
    mut stream: tokio::net::TcpStream,
    secret: String,
    replay: Arc<ReplayGuard>,
    received_hb: Arc<Mutex<Vec<ProbeHeartbeat>>>,
    received_logs: Arc<Mutex<Vec<ProbeLogBatch>>>,
    cfg: Arc<MockHubConfig>,
) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;

    loop {
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&buf[..pos]);
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && buf.len() >= end + content_len
        {
            break;
        }
    }

    let Some(end) = header_end else {
        return;
    };
    let head_str = String::from_utf8_lossy(&buf[..end - 4]);
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("");
    let path = req_line.split_whitespace().nth(1).unwrap_or("");
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body = &buf[end..end + content_len];

    let node = headers.get("x-cardo-node").cloned().unwrap_or_default();
    let ts: i64 = headers
        .get("x-cardo-timestamp")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let nonce = headers
        .get("x-cardo-nonce")
        .cloned()
        .unwrap_or_else(|| node.clone());
    let sig = headers
        .get("x-cardo-signature")
        .cloned()
        .unwrap_or_default();

    let verified = replay.verify_and_record(
        secret.as_bytes(),
        ts,
        &nonce,
        body,
        &sig,
        Utc::now().timestamp(),
    );

    let (status, resp_body) = match verified {
        Err(e) => (
            "401 Unauthorized",
            format!("{{\"ok\":false,\"error\":\"{e}\"}}"),
        ),
        Ok(()) if path == "/api/probe/heartbeat" => {
            if cfg
                .fail_hb_count
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
                .is_ok()
            {
                (
                    "503 Service Unavailable",
                    "{\"ok\":false,\"error\":\"hub restarting\"}".to_string(),
                )
            } else if let Ok(hb) = serde_json::from_slice::<ProbeHeartbeat>(body) {
                if let Ok(mut guard) = received_hb.lock() {
                    guard.push(hb);
                }
                let oversized = cfg.oversized_response_bytes.load(Ordering::SeqCst);
                if oversized > 0 {
                    ("200 OK", "X".repeat(oversized))
                } else {
                    (
                        "200 OK",
                        "{\"ok\":true,\"data\":{\"accepted\":true}}".to_string(),
                    )
                }
            } else {
                ("400 Bad Request", "{\"ok\":false}".to_string())
            }
        }
        Ok(()) if path == "/api/probe/logs" => {
            if cfg
                .fail_logs_count
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
                .is_ok()
            {
                (
                    "503 Service Unavailable",
                    "{\"ok\":false,\"error\":\"log ingestion busy\"}".to_string(),
                )
            } else if let Ok(batch) = serde_json::from_slice::<ProbeLogBatch>(body) {
                if let Ok(mut guard) = received_logs.lock() {
                    guard.push(batch);
                }
                (
                    "200 OK",
                    "{\"ok\":true,\"data\":{\"ingested\":1}}".to_string(),
                )
            } else {
                ("400 Bad Request", "{\"ok\":false}".to_string())
            }
        }
        Ok(()) => ("404 Not Found", "{\"ok\":false}".to_string()),
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

async fn spawn_mock_hub(
    secret: &str,
    cfg: Arc<MockHubConfig>,
) -> (
    String,
    Arc<Mutex<Vec<ProbeHeartbeat>>>,
    Arc<Mutex<Vec<ProbeLogBatch>>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock hub listener");
    let addr = listener.local_addr().expect("read mock hub local addr");
    let replay = Arc::new(ReplayGuard::new(300));
    let hbs = Arc::new(Mutex::new(Vec::<ProbeHeartbeat>::new()));
    let logs = Arc::new(Mutex::new(Vec::<ProbeLogBatch>::new()));

    let srv_secret = secret.to_string();
    let srv_replay = Arc::clone(&replay);
    let srv_hbs = Arc::clone(&hbs);
    let srv_logs = Arc::clone(&logs);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let s = srv_secret.clone();
            let r = Arc::clone(&srv_replay);
            let h = Arc::clone(&srv_hbs);
            let l = Arc::clone(&srv_logs);
            let c = Arc::clone(&cfg);
            tokio::spawn(async move {
                handle_http_conn(stream, s, r, h, l, c).await;
            });
        }
    });

    (format!("http://{addr}"), hbs, logs)
}

#[tokio::test]
async fn cardo_probe_once_sends_hmac_signed_heartbeat_and_redacted_logs() {
    let tmp = tempfile::tempdir().unwrap();
    let secret = "e2e-probe-hmac-secret-9876543210";
    let secret_file = tmp.path().join("probe.key");
    write_file_0600(&secret_file, secret.as_bytes()).unwrap();

    let resolved = resolve_hmac_secret(Some(&secret_file), None).unwrap();
    assert_eq!(format!("{resolved:?}"), "[REDACTED]");

    let log_file = tmp.path().join("edge-app.log");
    let raw_token = ["ghp_", "0123456789abcdef0123456789abcdef"].concat();
    let fake_email = ["operator", "example.com"].join("@");
    std::fs::write(
        &log_file,
        format!("WARN upstream auth token={raw_token} user={fake_email}\n"),
    )
    .unwrap();

    let (hub_url, hbs, logs) = spawn_mock_hub(secret, Arc::new(MockHubConfig::default())).await;

    let bin = env!("CARGO_BIN_EXE_cardo-probe");
    let secret_file_str = secret_file.display().to_string();
    let log_arg = format!("edge-app:{}", log_file.display());

    let out = run_cmd_with_allowlist(
        bin,
        &[
            "--hub-url",
            &hub_url,
            "--node-id",
            "edge-e2e-01",
            "--role",
            "relay",
            "--hmac-secret-file",
            &secret_file_str,
            "--log-file",
            &log_arg,
            "--once",
        ],
        None,
        15,
        &[bin],
    )
    .await
    .unwrap();
    assert_eq!(out.status_code, 0, "stderr: {}", out.stderr);

    let got_hbs = hbs.lock().unwrap();
    assert_eq!(got_hbs.len(), 1);
    assert_eq!(got_hbs[0].node_id, "edge-e2e-01");
    assert_eq!(got_hbs[0].role, "relay");

    let got_logs = logs.lock().unwrap();
    assert_eq!(got_logs.len(), 1);
    assert_eq!(got_logs[0].node_id, "edge-e2e-01");
    assert_eq!(got_logs[0].records.len(), 1);
    let msg = &got_logs[0].records[0].message;
    assert!(
        !msg.contains(&raw_token),
        "raw token must be redacted BEFORE signing"
    );
    assert!(
        !msg.contains(&fake_email),
        "email must be redacted BEFORE signing"
    );
    assert!(msg.contains("[REDACTED"));
}

#[tokio::test]
async fn zero_log_loss_across_hub_503_outage_and_no_duplication_after_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let secret = "e2e-outage-secret-123456";
    let secret_file = tmp.path().join("probe.key");
    write_file_0600(&secret_file, secret.as_bytes()).unwrap();
    let hmac_secret = resolve_hmac_secret(Some(&secret_file), None).unwrap();
    assert_eq!(format!("{hmac_secret:?}"), "[REDACTED]");

    let log_file = tmp.path().join("outage.log");
    let leaked_key = ["sk", "-", "outagesecretkey9876543210"].concat();
    std::fs::write(
        &log_file,
        format!("INFO pre-outage-1\nERROR pre-outage-2 key={leaked_key}\n"),
    )
    .unwrap();

    let cfg = Arc::new(MockHubConfig {
        fail_logs_count: AtomicUsize::new(1),
        fail_hb_count: AtomicUsize::new(0),
        oversized_response_bytes: AtomicUsize::new(0),
    });
    let (hub_url, hbs, logs) = spawn_mock_hub(secret, cfg).await;

    let client = build_probe_http_client(None).unwrap();
    let mut prev_cpu = None;
    let mut tailer = IncrementalLogTailer::new();
    let specs = vec![LogFileSpec::parse(&format!("outage:{}", log_file.display())).unwrap()];

    let err = push_probe_cycle(
        &client,
        &hub_url,
        "edge-outage-01",
        "edge",
        &hmac_secret,
        &mut prev_cpu,
        &mut tailer,
        &specs,
        &[],
        false,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("503"));
    assert_eq!(hbs.lock().unwrap().len(), 1);
    assert!(logs.lock().unwrap().is_empty());

    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&log_file)
        .unwrap();
    writeln!(f, "WARN during-outage-3").unwrap();

    let (ok, count) = push_probe_cycle(
        &client,
        &hub_url,
        "edge-outage-01",
        "edge",
        &hmac_secret,
        &mut prev_cpu,
        &mut tailer,
        &specs,
        &[],
        false,
    )
    .await
    .unwrap();
    assert!(ok);
    assert_eq!(count, 3);

    {
        let got_logs = logs.lock().unwrap();
        assert_eq!(got_logs.len(), 1);
        let msgs: Vec<&str> = got_logs[0]
            .records
            .iter()
            .map(|r| r.message.as_str())
            .collect();
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[0], "INFO pre-outage-1");
        assert!(!msgs[1].contains(&leaked_key));
        assert!(msgs[1].contains("[REDACTED_TOKEN]"));
        assert_eq!(msgs[2], "WARN during-outage-3");
    }

    let (ok3, count3) = push_probe_cycle(
        &client,
        &hub_url,
        "edge-outage-01",
        "edge",
        &hmac_secret,
        &mut prev_cpu,
        &mut tailer,
        &specs,
        &[],
        false,
    )
    .await
    .unwrap();
    assert!(ok3);
    assert_eq!(count3, 0);
    assert_eq!(logs.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn e2e_rotation_truncation_and_utf8_64k_boundary_delivery() {
    let tmp = tempfile::tempdir().unwrap();
    let secret = "e2e-boundary-secret-abcdef";
    let (hub_url, _hbs, logs) = spawn_mock_hub(secret, Arc::new(MockHubConfig::default())).await;

    let log_file = tmp.path().join("boundary.log");
    let rotated_file = tmp.path().join("boundary.log.1");
    let prefix = "z".repeat(64 * 1024 - 2);
    std::fs::write(&log_file, format!("{prefix}中文🦀\n")).unwrap();

    let client = build_probe_http_client(None).unwrap();
    let mut prev_cpu = None;
    let mut tailer = IncrementalLogTailer::new();
    let specs = vec![LogFileSpec::parse(&format!("boundary:{}", log_file.display())).unwrap()];

    let (_, c1) = push_probe_cycle(
        &client,
        &hub_url,
        "edge-b-01",
        "edge",
        secret,
        &mut prev_cpu,
        &mut tailer,
        &specs,
        &[],
        false,
    )
    .await
    .unwrap();
    let (_, c2) = push_probe_cycle(
        &client,
        &hub_url,
        "edge-b-01",
        "edge",
        secret,
        &mut prev_cpu,
        &mut tailer,
        &specs,
        &[],
        false,
    )
    .await
    .unwrap();
    assert_eq!(c1, 1);
    assert_eq!(c2, 1);

    std::fs::rename(&log_file, &rotated_file).unwrap();
    std::fs::write(&log_file, "INFO after-inode-rotation\n").unwrap();
    let (_, c3) = push_probe_cycle(
        &client,
        &hub_url,
        "edge-b-01",
        "edge",
        secret,
        &mut prev_cpu,
        &mut tailer,
        &specs,
        &[],
        false,
    )
    .await
    .unwrap();
    assert_eq!(c3, 1);

    std::fs::write(&log_file, "INFO trunc\n").unwrap();
    let (_, c4) = push_probe_cycle(
        &client,
        &hub_url,
        "edge-b-01",
        "edge",
        secret,
        &mut prev_cpu,
        &mut tailer,
        &specs,
        &[],
        false,
    )
    .await
    .unwrap();
    assert_eq!(c4, 1);

    let got_logs = logs.lock().unwrap();
    assert_eq!(got_logs.len(), 4);
    assert!(!got_logs[0].records[0].message.contains('\u{FFFD}'));
    assert_eq!(got_logs[1].records[0].message, "中文🦀");
    assert_eq!(got_logs[2].records[0].message, "INFO after-inode-rotation");
    assert_eq!(got_logs[3].records[0].message, "INFO trunc");
}

#[tokio::test]
async fn e2e_bounded_response_drain_survives_oversized_hub_body() {
    let secret = "e2e-drain-secret-112233";
    let cfg = Arc::new(MockHubConfig {
        fail_logs_count: AtomicUsize::new(0),
        fail_hb_count: AtomicUsize::new(0),
        oversized_response_bytes: AtomicUsize::new(192 * 1024),
    });
    let (hub_url, hbs, _logs) = spawn_mock_hub(secret, cfg).await;

    let client = build_probe_http_client(None).unwrap();
    let hb_url = format!("{hub_url}/api/probe/heartbeat");
    let hb = cardo_probe::collect_heartbeat("edge-drain-01", "edge", &mut None, &[]).await;
    let status = send_signed_json(&client, &hb_url, "edge-drain-01", secret, &hb)
        .await
        .unwrap();
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(hbs.lock().unwrap().len(), 1);
}
