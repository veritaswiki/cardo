use crate::tailer::{IncrementalLogTailer, LogFileSpec};
use crate::telemetry::collect_heartbeat;
use anyhow::{Context, Result, bail};
use cardo_core::CARDO_VERSION;
use cardo_core::config::SecretRef;
use cardo_core::crypto::sign_probe_payload;
use cardo_core::model::ProbeLogBatch;
use cardo_core::redact::redact_text;
use cardo_core::telemetry::CpuSample;
use cardo_core::update::build_http_client;
use cardo_core::zeroize_secret::ZeroizingString;
use chrono::Utc;
use serde::Serialize;
use std::path::Path;
use std::time::Duration;

const MAX_PROBE_RESPONSE_DRAIN_BYTES: usize = 64 * 1024;

pub fn resolve_hmac_secret(
    secret_file: Option<&Path>,
    secret_env_name: Option<&str>,
) -> Result<ZeroizingString> {
    let raw = if let Some(path) = secret_file {
        SecretRef::new(format!("file:{}", path.display())).resolve(true)?
    } else {
        let env_name = secret_env_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("CARDO_PROBE_HMAC_SECRET");
        SecretRef::new(format!("env:{env_name}")).resolve(true)?
    };
    Ok(ZeroizingString::new(raw))
}

pub fn build_probe_http_client(proxy_url: Option<&str>) -> Result<reqwest::Client> {
    build_http_client(
        &format!("cardo-probe/{CARDO_VERSION}"),
        proxy_url,
        Duration::from_secs(15),
        true,
        false,
    )
}

async fn drain_response_bounded(mut resp: reqwest::Response) -> usize {
    let mut drained = 0usize;
    while let Ok(Some(chunk)) = resp.chunk().await {
        drained = drained.saturating_add(chunk.len());
        if drained >= MAX_PROBE_RESPONSE_DRAIN_BYTES {
            break;
        }
    }
    drained
}

pub async fn send_signed_json<T: Serialize>(
    client: &reqwest::Client,
    url: &str,
    node_id: &str,
    hmac_secret: &str,
    payload: &T,
) -> Result<reqwest::StatusCode> {
    let body = serde_json::to_vec(payload).context("failed serializing probe payload")?;
    let ts = Utc::now().timestamp();
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let sig = sign_probe_payload(hmac_secret.as_bytes(), ts, &nonce, &body)?;

    let resp = client
        .post(url)
        .header("Content-Type", "application/json")
        .header("X-Cardo-Node", node_id)
        .header("X-Cardo-Timestamp", ts.to_string())
        .header("X-Cardo-Nonce", nonce)
        .header("X-Cardo-Signature", sig)
        .body(body)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("probe HTTP request failed: {}", e.without_url()))?;

    let status = resp.status();
    let _ = drain_response_bounded(resp).await;
    Ok(status)
}

#[allow(clippy::too_many_arguments)]
pub async fn push_probe_cycle(
    client: &reqwest::Client,
    hub_url: &str,
    node_id: &str,
    role: &str,
    hmac_secret: &str,
    prev_cpu: &mut Option<CpuSample>,
    tailer: &mut IncrementalLogTailer,
    log_files: &[LogFileSpec],
    systemd_units: &[String],
    send_empty_log_batch: bool,
) -> Result<(bool, usize)> {
    let base = hub_url.trim_end_matches('/');
    let hb_url = format!("{base}/api/probe/heartbeat");
    let logs_url = format!("{base}/api/probe/logs");

    let hb = collect_heartbeat(node_id, role, prev_cpu, systemd_units).await;
    let hb_status = send_signed_json(client, &hb_url, node_id, hmac_secret, &hb).await?;
    if !hb_status.is_success() {
        bail!("hub rejected heartbeat with HTTP {hb_status}");
    }

    let (mut records, receipt) = tailer
        .poll_staged(log_files, systemd_units)
        .await
        .into_parts();

    for rec in &mut records {
        rec.message = redact_text(&rec.message);
    }

    let count = records.len();
    if count > 0 || send_empty_log_batch {
        let batch = ProbeLogBatch {
            node_id: node_id.to_string(),
            sent_at: Utc::now(),
            records,
        };
        let log_status = send_signed_json(client, &logs_url, node_id, hmac_secret, &batch).await?;
        if !log_status.is_success() {
            bail!("hub rejected log batch with HTTP {log_status}");
        }
    }

    tailer.commit_stage(receipt);
    Ok((true, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardo_core::crypto::write_file_0600;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn resolve_hmac_secret_enforces_0600_hides_paths_and_redacts_debug() {
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join("probe-secret.key");
        write_file_0600(&key_path, b"probe-hmac-secret-val\n").unwrap();
        let resolved = resolve_hmac_secret(Some(&key_path), None).unwrap();
        assert_eq!(resolved.as_str(), "probe-hmac-secret-val");
        assert_eq!(format!("{resolved:?}"), "[REDACTED]");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = resolve_hmac_secret(Some(&key_path), None).unwrap_err();
            assert!(err.to_string().contains("0600"));
            assert!(!err.to_string().contains("probe-secret.key"));
        }
    }

    #[tokio::test]
    async fn send_signed_json_drains_oversized_response_body_boundedly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 4096];
                let _ = stream.read(&mut req_buf).await;
                let oversized_len = 256 * 1024;
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {oversized_len}\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let chunk = vec![b'A'; 16 * 1024];
                for _ in 0..(oversized_len / chunk.len()) {
                    if stream.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            }
        });

        let client = build_probe_http_client(None).unwrap();
        let url = format!("http://{addr}/api/probe/heartbeat");
        let payload = serde_json::json!({"ping": true});
        let status = send_signed_json(&client, &url, "node-01", "test-secret", &payload)
            .await
            .unwrap();
        assert_eq!(status, reqwest::StatusCode::OK);
    }

    #[tokio::test]
    async fn probe_http_client_does_not_follow_302_redirects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let redirected_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&redirected_hits);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 4096];
                let n = stream.read(&mut req_buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(req_buf.get(..n).unwrap_or_default());
                let resp = if req_text.contains(" /redirected ") {
                    hits_clone.fetch_add(1, Ordering::SeqCst);
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        .to_string()
                } else {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{addr}/redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                };
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let client = build_probe_http_client(None).unwrap();
        let url = format!("http://{addr}/api/probe/heartbeat");
        let payload = serde_json::json!({"ping": true});
        let status = send_signed_json(&client, &url, "node-01", "test-secret", &payload)
            .await
            .unwrap();
        assert_eq!(status, reqwest::StatusCode::FOUND);
        assert_eq!(redirected_hits.load(Ordering::SeqCst), 0);
    }
}
