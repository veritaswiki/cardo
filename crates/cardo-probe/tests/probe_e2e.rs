//! End-to-end test for `cardo-probe --once` pushing HMAC-SHA256 signed
//! heartbeats and pre-redacted log batches to a live loopback hub listener.

use cardo_core::crypto::{ReplayGuard, write_file_0600};
use cardo_core::exec::run_cmd_with_allowlist;
use cardo_core::model::{ProbeHeartbeat, ProbeLogBatch};
use chrono::Utc;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn handle_http_conn(
    mut stream: tokio::net::TcpStream,
    secret: String,
    replay: Arc<ReplayGuard>,
    received_hb: Arc<Mutex<Vec<ProbeHeartbeat>>>,
    received_logs: Arc<Mutex<Vec<ProbeLogBatch>>>,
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
            if let Ok(hb) = serde_json::from_slice::<ProbeHeartbeat>(body) {
                if let Ok(mut guard) = received_hb.lock() {
                    guard.push(hb);
                }
                (
                    "200 OK",
                    "{\"ok\":true,\"data\":{\"accepted\":true}}".to_string(),
                )
            } else {
                ("400 Bad Request", "{\"ok\":false}".to_string())
            }
        }
        Ok(()) if path == "/api/probe/logs" => {
            if let Ok(batch) = serde_json::from_slice::<ProbeLogBatch>(body) {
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

#[tokio::test]
async fn cardo_probe_once_sends_hmac_signed_heartbeat_and_redacted_logs() {
    let tmp = tempfile::tempdir().unwrap();
    let secret = "e2e-probe-hmac-secret-9876543210";
    let secret_file = tmp.path().join("probe.key");
    write_file_0600(&secret_file, secret.as_bytes()).unwrap();

    let log_file = tmp.path().join("edge-app.log");
    let raw_token = ["ghp_", "0123456789abcdef0123456789abcdef"].concat();
    let fake_email = ["operator", "example.com"].join("@");
    std::fs::write(
        &log_file,
        format!("WARN upstream auth token={raw_token} user={fake_email}\n"),
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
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
            tokio::spawn(async move {
                handle_http_conn(stream, s, r, h, l).await;
            });
        }
    });

    let bin = env!("CARGO_BIN_EXE_cardo-probe");
    let hub_url = format!("http://{addr}");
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
