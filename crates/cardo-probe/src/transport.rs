//! Secret resolution, HTTP client construction, and HMAC-SHA256 signed hub pushes.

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
use chrono::Utc;
use serde::Serialize;
use std::path::Path;
use std::time::Duration;

pub fn resolve_hmac_secret(
    secret_file: Option<&Path>,
    secret_env_name: Option<&str>,
) -> Result<String> {
    if let Some(path) = secret_file {
        return SecretRef::new(format!("file:{}", path.display())).resolve(true);
    }

    let env_name = secret_env_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("CARDO_PROBE_HMAC_SECRET");
    SecretRef::new(format!("env:{env_name}")).resolve(true)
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

/// Sends an HMAC-SHA256 signed JSON payload to the Cardo hub.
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
    // Drain response body so HTTP/1.1 keep-alive connections return cleanly to the pool.
    let _ = resp.bytes().await;
    Ok(status)
}

/// Pushes one signed heartbeat and one signed redacted log batch (when records exist
/// or `send_empty_log_batch` is true, e.g. in `--once` verification mode).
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

    let mut records = tailer.poll_files(log_files).await;
    records.extend(tailer.poll_systemd_units(systemd_units).await);

    // Final defense-in-depth redaction guarantee BEFORE signing & transmitting.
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

    Ok((true, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardo_core::crypto::write_file_0600;

    #[test]
    fn resolve_hmac_secret_enforces_0600_and_hides_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join("probe-secret.key");
        write_file_0600(&key_path, b"probe-hmac-secret-val\n").unwrap();
        assert_eq!(
            resolve_hmac_secret(Some(&key_path), None).unwrap(),
            "probe-hmac-secret-val"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = resolve_hmac_secret(Some(&key_path), None).unwrap_err();
            assert!(err.to_string().contains("0600"));
            assert!(!err.to_string().contains("probe-secret.key"));
        }
    }
}
