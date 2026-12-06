//! `cardo-probe` library:
//! - Minimal-footprint edge telemetry collection (CPU/steal%, memory, disks, systemd units, RSS)
//! - Incremental rotation-safe allowlisted file & journald log tailer with mandatory
//!   `cardo_core::redact::redact_text` BEFORE HMAC-SHA256 signing
//! - Exponential backoff state machine preventing hub reconnect storms
//! - Signed `socks5h://`-aware idle-gated incremental self-updater with `.bak` rollback

use anyhow::{Context, Result, bail};
use cardo_core::CARDO_VERSION;
use cardo_core::config::SecretRef;
use cardo_core::crypto::sign_probe_payload;
use cardo_core::exec::run_cmd;
use cardo_core::model::{
    DiskUsageView, ProbeHeartbeat, ProbeLogBatch, ProbeLogRecord, ServiceUnitStatus, Severity,
};
use cardo_core::redact::redact_text;
use cardo_core::telemetry::{
    CpuSample, compute_cpu_pcts, is_valid_unit_name, parse_df_all_mounts,
    parse_systemctl_list_units, read_cpu_cores, read_hostname, read_loadavg, read_meminfo,
    read_proc_stat_cpu, read_self_rss_kib, read_uptime_secs,
};
use cardo_core::update::build_http_client;
use chrono::Utc;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};

const MAX_TAIL_BYTES_PER_TICK: usize = 64 * 1024;
const MAX_LINES_PER_FILE_PER_TICK: usize = 200;

// ---------------------------------------------------------------------------
// Exponential Backoff (No Reconnect Storm)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct BackoffState {
    base_secs: u64,
    max_secs: u64,
    consecutive_failures: u32,
}

impl BackoffState {
    pub fn new(base_secs: u64, max_secs: u64) -> Self {
        let base = base_secs.max(5);
        Self {
            base_secs: base,
            max_secs: max_secs.max(base),
            consecutive_failures: 0,
        }
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    pub fn on_success(&mut self) -> Duration {
        self.consecutive_failures = 0;
        Duration::from_secs(self.base_secs)
    }

    pub fn on_failure(&mut self) -> Duration {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let shift = (self.consecutive_failures - 1).min(10);
        let delay = self
            .base_secs
            .saturating_mul(1u64 << shift)
            .min(self.max_secs);
        Duration::from_secs(delay)
    }
}

// ---------------------------------------------------------------------------
// Secret Resolution & HTTP Client
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Incremental Allowlisted Log Tailer (Mandatory Redact Before Signing)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct LogFileSpec {
    pub service: String,
    pub path: PathBuf,
}

impl LogFileSpec {
    /// Parses either `service:/path/to/file.log` or `/path/to/file.log`.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("empty --log-file entry");
        }
        if let Some((svc, path_str)) = trimmed.split_once(':')
            && !svc.is_empty()
            && !svc.contains('/')
            && !path_str.is_empty()
        {
            return Ok(Self {
                service: svc.trim().to_string(),
                path: PathBuf::from(path_str.trim()),
            });
        }
        let path = PathBuf::from(trimmed);
        let service = path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("file")
            .to_string();
        Ok(Self { service, path })
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct FileCursor {
    offset: u64,
    inode: Option<u64>,
}

#[derive(Debug, Default)]
pub struct IncrementalLogTailer {
    cursors: HashMap<PathBuf, FileCursor>,
    last_journal_ts: Option<chrono::DateTime<Utc>>,
}

impl IncrementalLogTailer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads newly appended lines from each allowlisted log file, handles log
    /// rotation/truncation, and ALWAYS runs `cardo_core::redact::redact_text`
    /// on every record before returning.
    pub async fn poll_files(&mut self, specs: &[LogFileSpec]) -> Vec<ProbeLogRecord> {
        let mut records = Vec::new();
        for spec in specs {
            if let Ok(lines) = self.read_new_lines(&spec.path).await {
                for line in lines {
                    let clean = redact_text(&line);
                    let severity = Severity::infer_from_log_line(&clean);
                    records.push(ProbeLogRecord {
                        ts: Utc::now(),
                        service: spec.service.clone(),
                        severity,
                        message: clean,
                    });
                }
            }
        }
        records
    }

    async fn read_new_lines(&mut self, path: &Path) -> Result<Vec<String>> {
        let meta = tokio::fs::metadata(path).await?;
        let file_len = meta.len();
        #[cfg(unix)]
        let inode = {
            use std::os::unix::fs::MetadataExt;
            Some(meta.ino())
        };
        #[cfg(not(unix))]
        let inode = None;

        let cursor = self.cursors.entry(path.to_path_buf()).or_default();
        if cursor.inode != inode || file_len < cursor.offset {
            cursor.offset = 0;
            cursor.inode = inode;
        }
        if file_len == cursor.offset {
            return Ok(Vec::new());
        }

        let to_read = (file_len - cursor.offset).min(MAX_TAIL_BYTES_PER_TICK as u64) as usize;
        let mut file = File::open(path).await?;
        file.seek(SeekFrom::Start(cursor.offset)).await?;
        let mut buf = vec![0u8; to_read];
        let mut total_read = 0usize;
        while total_read < to_read {
            let Some(dst) = buf.get_mut(total_read..) else {
                break;
            };
            let n = file.read(dst).await?;
            if n == 0 {
                break;
            }
            total_read += n;
        }
        buf.truncate(total_read);

        // Advance cursor strictly on `\n` boundaries and cap at MAX_LINES_PER_FILE_PER_TICK
        // so burst writes (>200 lines) and multi-byte UTF-8 characters at 64 KiB are never
        // dropped or split across ticks.
        let mut lines = Vec::new();
        let mut pos = 0usize;
        let mut consumed = 0usize;
        while pos < buf.len() && lines.len() < MAX_LINES_PER_FILE_PER_TICK {
            let Some(remaining) = buf.get(pos..) else {
                break;
            };
            let Some(rel_nl) = remaining.iter().position(|&b| b == b'\n') else {
                break;
            };
            let line_end = pos + rel_nl;
            let Some(raw_line) = buf.get(pos..line_end) else {
                break;
            };
            let line_str = String::from_utf8_lossy(raw_line);
            let trimmed = line_str.trim();
            if !trimmed.is_empty() {
                lines.push(trimmed.to_string());
            }
            pos = line_end + 1;
            consumed = pos;
        }

        // Prevent permanent stall if an unbounded >64 KiB line lacks `\n`:
        // stop on a valid UTF-8 boundary so multi-byte characters are never split.
        if consumed == 0 && buf.len() == MAX_TAIL_BYTES_PER_TICK {
            let valid_len = utf8_floor_boundary(&buf);
            if let Some(prefix) = buf.get(..valid_len)
                && !prefix.is_empty()
            {
                let line_str = String::from_utf8_lossy(prefix);
                let trimmed = line_str.trim();
                if !trimmed.is_empty() {
                    lines.push(trimmed.to_string());
                }
                consumed = valid_len;
            }
        }

        cursor.offset = cursor.offset.saturating_add(consumed as u64);
        Ok(lines)
    }

    /// Reads recent lines from allowlisted systemd units via safe `run_cmd("journalctl", ...)`
    /// and ALWAYS redacts before returning.
    pub async fn poll_systemd_units(&mut self, units: &[String]) -> Vec<ProbeLogRecord> {
        let mut records = Vec::new();
        if units.is_empty() {
            return records;
        }
        let since_str = self
            .last_journal_ts
            .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
            .unwrap_or_else(|| "5 minutes ago".to_string());
        self.last_journal_ts = Some(Utc::now());

        for unit in units {
            if !is_valid_unit_name(unit) {
                continue;
            }
            let args = [
                "-u",
                unit.as_str(),
                "--since",
                since_str.as_str(),
                "-n",
                "50",
                "--no-pager",
                "-o",
                "cat",
            ];
            let Ok(out) = run_cmd("journalctl", &args, None, 3).await else {
                continue;
            };
            if out.status_code != 0 {
                continue;
            }
            for line in out.stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
                let clean = redact_text(line);
                records.push(ProbeLogRecord {
                    ts: Utc::now(),
                    service: unit.clone(),
                    severity: Severity::infer_from_log_line(&clean),
                    message: clean,
                });
            }
        }
        records
    }
}

fn utf8_floor_boundary(buf: &[u8]) -> usize {
    match std::str::from_utf8(buf) {
        Ok(_) => buf.len(),
        Err(err) => {
            if err.error_len().is_none() {
                err.valid_up_to()
            } else {
                let mut end = buf.len();
                let mut back = 0usize;
                while end > 0 && back < 3 && (buf[end - 1] & 0b1100_0000) == 0b1000_0000 {
                    end -= 1;
                    back += 1;
                }
                if end > 0 && (buf[end - 1] & 0b1100_0000) == 0b1100_0000 {
                    let lead = buf[end - 1];
                    let expected_len = if lead & 0b1111_1000 == 0b1111_0000 {
                        4
                    } else if lead & 0b1111_0000 == 0b1110_0000 {
                        3
                    } else if lead & 0b1110_0000 == 0b1100_0000 {
                        2
                    } else {
                        1
                    };
                    if buf.len() - (end - 1) < expected_len {
                        end -= 1;
                    } else {
                        return buf.len();
                    }
                }
                if end == 0 { buf.len() } else { end }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Telemetry Collection & Signed Push
// ---------------------------------------------------------------------------

pub async fn collect_heartbeat(
    node_id: &str,
    role: &str,
    prev_cpu: &mut Option<CpuSample>,
    systemd_units: &[String],
) -> ProbeHeartbeat {
    let hostname = read_hostname(node_id);
    let cpu_cores = read_cpu_cores();
    let mem = read_meminfo();
    let (load_1m, _, _) = read_loadavg();
    let uptime_secs = read_uptime_secs();
    let rss_kib = read_self_rss_kib();

    let curr_cpu = read_proc_stat_cpu("cpu");
    let (cpu_user_pct, cpu_system_pct, cpu_steal_pct) = match (*prev_cpu, curr_cpu) {
        (Some(p), Some(c)) => {
            let (u, s, st, _) = compute_cpu_pcts(p, c);
            (u, s, st)
        }
        _ => (0.0, 0.0, 0.0),
    };
    *prev_cpu = curr_cpu;

    let (tailscale_ip, disks, services) = tokio::join!(
        collect_tailscale_ip(),
        collect_disks(),
        collect_services(systemd_units),
    );

    ProbeHeartbeat {
        node_id: node_id.to_string(),
        hostname,
        role: role.to_string(),
        tailscale_ip,
        cpu_cores,
        cpu_user_pct,
        cpu_system_pct,
        cpu_steal_pct,
        mem_used_mib: mem.mem_used_mib,
        mem_total_mib: mem.mem_total_mib,
        mem_avail_mib: mem.mem_available_mib,
        load_1m,
        uptime_secs,
        rss_kib,
        disks,
        services,
        timestamp: Utc::now(),
        workspace_id: None,
    }
}

async fn collect_tailscale_ip() -> Option<String> {
    let out = run_cmd("tailscale", &["ip", "-4"], None, 2).await.ok()?;
    if out.status_code != 0 {
        return None;
    }
    out.stdout
        .lines()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .map(String::from)
}

async fn collect_disks() -> Vec<DiskUsageView> {
    let Ok(out) = run_cmd("df", &["-PB1", "/"], None, 3).await else {
        return Vec::new();
    };
    if out.status_code != 0 {
        return Vec::new();
    }
    parse_df_all_mounts(&out.stdout)
        .into_iter()
        .map(|d| {
            let severity = if d.used_pct >= 90 {
                Severity::Critical
            } else if d.used_pct >= 80 {
                Severity::Warn
            } else {
                Severity::Ok
            };
            DiskUsageView {
                mount: d.mount,
                filesystem: d.filesystem,
                total_gib: d.total_gib,
                used_gib: d.used_gib,
                avail_gib: d.avail_gib,
                used_pct: d.used_pct,
                severity,
            }
        })
        .collect()
}

async fn collect_services(allowlisted_units: &[String]) -> Vec<ServiceUnitStatus> {
    if !allowlisted_units.is_empty() {
        let mut results = Vec::new();
        for unit in allowlisted_units {
            if !is_valid_unit_name(unit) {
                continue;
            }
            let state = match run_cmd("systemctl", &["is-active", unit], None, 3).await {
                Ok(out) => {
                    let s = out.stdout.trim();
                    if s.is_empty() {
                        "unknown".to_string()
                    } else {
                        s.to_string()
                    }
                }
                Err(_) => "unknown".to_string(),
            };
            results.push(ServiceUnitStatus {
                name: unit.clone(),
                scope: "system".to_string(),
                active: state == "active",
                state,
                memory_mib: None,
                latency_ms: None,
            });
        }
        return results;
    }

    let Ok(out) = run_cmd(
        "systemctl",
        &[
            "list-units",
            "--type=service",
            "--state=running",
            "--no-pager",
            "--no-legend",
            "--plain",
        ],
        None,
        3,
    )
    .await
    else {
        return Vec::new();
    };
    if out.status_code != 0 {
        return Vec::new();
    }
    parse_systemctl_list_units(&out.stdout)
        .into_iter()
        .filter(|r| !cardo_core::telemetry::is_noise_service(&r.unit))
        .take(20)
        .map(|r| ServiceUnitStatus {
            name: r.unit,
            scope: "system".to_string(),
            active: r.active_state == "active",
            state: r.active_state,
            memory_mib: None,
            latency_ms: None,
        })
        .collect()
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
    fn exponential_backoff_caps_and_resets_cleanly() {
        let mut b = BackoffState::new(15, 120);
        assert_eq!(b.on_failure().as_secs(), 15);
        assert_eq!(b.on_failure().as_secs(), 30);
        assert_eq!(b.on_failure().as_secs(), 60);
        assert_eq!(b.on_failure().as_secs(), 120);
        assert_eq!(b.on_failure().as_secs(), 120);
        assert_eq!(b.on_success().as_secs(), 15);
        assert_eq!(b.consecutive_failures(), 0);
    }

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

    #[tokio::test]
    async fn incremental_tailer_redacts_secrets_and_handles_rotation() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("sing-box.log");
        let leaked = ["sk", "-", "supersecretprobe1234567890"].concat();
        std::fs::write(
            &log_path,
            format!("INFO started\nWARN slow relay\nERROR auth failed key={leaked}\n"),
        )
        .unwrap();

        let specs = vec![LogFileSpec::parse(&format!("sing-box:{}", log_path.display())).unwrap()];
        let mut tailer = IncrementalLogTailer::new();

        let batch1 = tailer.poll_files(&specs).await;
        assert_eq!(batch1.len(), 3);
        assert_eq!(batch1[0].service, "sing-box");
        assert_eq!(batch1[0].severity, Severity::Ok);
        assert_eq!(batch1[1].severity, Severity::Warn);
        assert_eq!(batch1[2].severity, Severity::Critical);
        assert!(!batch1[2].message.contains(&leaked));
        assert!(batch1[2].message.contains("[REDACTED_TOKEN]"));

        // No new bytes -> empty batch
        assert!(tailer.poll_files(&specs).await.is_empty());

        // Append line -> incremental read only gets new line
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        use std::io::Write;
        writeln!(f, "FATAL crash detected").unwrap();
        let batch2 = tailer.poll_files(&specs).await;
        assert_eq!(batch2.len(), 1);
        assert_eq!(batch2[0].severity, Severity::Critical);

        // Simulate truncation / rotation
        std::fs::write(&log_path, "INFO rotated\n").unwrap();
        let batch3 = tailer.poll_files(&specs).await;
        assert_eq!(batch3.len(), 1);
        assert_eq!(batch3[0].message, "INFO rotated");
    }

    #[tokio::test]
    async fn incremental_tailer_burst_over_200_lines_and_utf8_64k_boundary_never_drops_or_splits() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("burst.log");

        // 1. Write 350 newline-terminated lines in a single burst (>200 per-tick cap).
        let mut content = String::new();
        for i in 1..=350 {
            content.push_str(&format!("INFO burst-line-{i:04}\n"));
        }
        std::fs::write(&log_path, &content).unwrap();

        let specs = vec![LogFileSpec::parse(&format!("burst:{}", log_path.display())).unwrap()];
        let mut tailer = IncrementalLogTailer::new();

        let tick1 = tailer.poll_files(&specs).await;
        let tick2 = tailer.poll_files(&specs).await;
        let tick3 = tailer.poll_files(&specs).await;
        assert_eq!(tick1.len(), 200);
        assert_eq!(tick2.len(), 150);
        assert!(tick3.is_empty());

        let all_msgs: Vec<String> = tick1.into_iter().chain(tick2).map(|r| r.message).collect();
        assert_eq!(all_msgs.len(), 350);
        for (idx, msg) in all_msgs.iter().enumerate() {
            assert_eq!(msg, &format!("INFO burst-line-{:04}", idx + 1));
        }

        // 2. Multi-byte UTF-8 line straddling the 64 KiB read chunk boundary must not split or corrupt.
        let utf8_path = tmp.path().join("utf8-boundary.log");
        let filler = "INFO ".to_string() + &"a".repeat(MAX_TAIL_BYTES_PER_TICK - 10) + "\n";
        let multi = "INFO 中文UTF8边界测试\n";
        std::fs::write(&utf8_path, format!("{filler}{multi}")).unwrap();

        let utf8_specs =
            vec![LogFileSpec::parse(&format!("utf8:{}", utf8_path.display())).unwrap()];
        let u1 = tailer.poll_files(&utf8_specs).await;
        let u2 = tailer.poll_files(&utf8_specs).await;
        let u3 = tailer.poll_files(&utf8_specs).await;
        let combined: Vec<String> = u1.into_iter().chain(u2).map(|r| r.message).collect();
        assert!(u3.is_empty());
        assert_eq!(combined.len(), 2);
        assert_eq!(combined[1], "INFO 中文UTF8边界测试");

        // 3. Unbounded >64 KiB single line without `\n` splitting inside a 3-byte UTF-8 char
        //    must advance cleanly on a UTF-8 char boundary without U+FFFD corruption or stall.
        let long_path = tmp.path().join("unbounded-utf8.log");
        let prefix = "x".repeat(MAX_TAIL_BYTES_PER_TICK - 1);
        let tail_word = "界尾\n";
        std::fs::write(&long_path, format!("{prefix}{tail_word}")).unwrap();

        let long_specs =
            vec![LogFileSpec::parse(&format!("long:{}", long_path.display())).unwrap()];
        let l1 = tailer.poll_files(&long_specs).await;
        let l2 = tailer.poll_files(&long_specs).await;
        let l3 = tailer.poll_files(&long_specs).await;
        assert_eq!(l1.len(), 1);
        assert_eq!(l2.len(), 1);
        assert!(l3.is_empty());
        assert!(!l1[0].message.contains('\u{FFFD}'));
        assert_eq!(l2[0].message, "界尾");
    }
}
