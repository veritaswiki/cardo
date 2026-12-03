//! `cardo-probe` library:
//! - Minimal-footprint edge telemetry collection (CPU/steal%, memory, disks, systemd units, RSS)
//! - Incremental rotation-safe allowlisted file & journald log tailer with mandatory
//!   `cardo_core::redact::redact_text` BEFORE HMAC-SHA256 signing
//! - Exponential backoff state machine preventing hub reconnect storms
//! - Signed `socks5h://`-aware idle-gated incremental self-updater with `.bak` rollback

use anyhow::{Context, Result, bail};
use cardo_core::CARDO_VERSION;
use cardo_core::crypto::{constant_time_str_eq, sha256_file, sha256_hex, sign_probe_payload};
use cardo_core::exec::{run_cmd, run_cmd_with_allowlist};
use cardo_core::model::{
    DiskUsageView, ProbeHeartbeat, ProbeLogBatch, ProbeLogRecord, ServiceUnitStatus, Severity,
};
use cardo_core::module::{verify_ed25519_hex, verify_ed25519_pubkey_hex};
use cardo_core::redact::redact_text;
use cardo_core::telemetry::{
    CpuSample, compute_cpu_pcts, is_valid_unit_name, parse_df_all_mounts,
    parse_systemctl_list_units, read_cpu_cores, read_hostname, read_loadavg, read_meminfo,
    read_proc_stat_cpu, read_self_rss_kib, read_uptime_secs,
};
use cardo_core::update::{
    IdleGateConfig, IdleGateDecision, IdleGateInput, MAX_BINARY_BYTES, ReleaseInfo,
    SignedReleaseManifest, apply_delta_to_staged_file, build_update_http_client,
    evaluate_idle_gate, parse_stable_semver, rollback_from_bak, select_latest_stable_release,
    stage_and_swap_binary,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

const MAX_TAIL_BYTES_PER_TICK: usize = 64 * 1024;
const MAX_LINES_PER_FILE_PER_TICK: usize = 200;
const MANIFEST_ASSET_NAME: &str = "release-manifest.json";
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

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
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed reading HMAC secret file {}", path.display()))?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            bail!("HMAC secret file {} is empty", path.display());
        }
        return Ok(trimmed);
    }

    let env_name = secret_env_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("CARDO_PROBE_HMAC_SECRET");
    let val = std::env::var(env_name).with_context(|| {
        format!("missing HMAC secret in env var '{env_name}' (or pass --hmac-secret-file)")
    })?;
    let trimmed = val.trim().to_string();
    if trimmed.is_empty() {
        bail!("HMAC secret env var '{env_name}' is empty");
    }
    Ok(trimmed)
}

pub fn build_probe_http_client(proxy_url: Option<&str>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent(format!("cardo-probe/{CARDO_VERSION}"))
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .pool_max_idle_per_host(1);

    if let Some(raw_proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed =
            Url::parse(raw_proxy).with_context(|| format!("invalid proxy URL '{raw_proxy}'"))?;
        if !matches!(parsed.scheme(), "http" | "https" | "socks5" | "socks5h") {
            bail!("unsupported proxy scheme '{}'", parsed.scheme());
        }
        let proxy = reqwest::Proxy::all(raw_proxy)
            .with_context(|| format!("failed configuring proxy '{raw_proxy}'"))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }

    builder.build().context("failed building probe HTTP client")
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
    pub fn poll_files(&mut self, specs: &[LogFileSpec]) -> Vec<ProbeLogRecord> {
        let mut records = Vec::new();
        for spec in specs {
            if let Ok(lines) = self.read_new_lines(&spec.path) {
                for line in lines {
                    let clean = redact_text(&line);
                    let severity = infer_log_severity(&clean);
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

    fn read_new_lines(&mut self, path: &Path) -> Result<Vec<String>> {
        let meta = std::fs::metadata(path)?;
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
        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(cursor.offset))?;
        let mut buf = vec![0u8; to_read];
        let n = file.read(&mut buf)?;
        buf.truncate(n);
        cursor.offset = cursor.offset.saturating_add(n as u64);

        let text = String::from_utf8_lossy(&buf);
        let lines: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .take(MAX_LINES_PER_FILE_PER_TICK)
            .map(String::from)
            .collect();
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
                    severity: infer_log_severity(&clean),
                    message: clean,
                });
            }
        }
        records
    }
}

pub fn infer_log_severity(line: &str) -> Severity {
    let upper = line.to_ascii_uppercase();
    if upper.contains("FATAL") || upper.contains("PANIC") || upper.contains("CRIT") {
        Severity::Critical
    } else if upper.contains("ERROR")
        || upper.contains("WARN")
        || upper.contains("FAIL")
        || upper.contains("DENIED")
    {
        Severity::Warn
    } else {
        Severity::Ok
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

    Ok(resp.status())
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

    let mut records = tailer.poll_files(log_files);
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

// ---------------------------------------------------------------------------
// Probe Idle-Aware Signed Self-Updater (socks5h:// + Ed25519 + .bak rollback)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ProbeSelfUpdateOptions {
    pub repo: String,
    pub api_base: String,
    pub proxy_url: Option<String>,
    pub pubkey_hex: Option<String>,
    pub target_version: Option<String>,
    pub check_only: bool,
    pub rollback: bool,
    pub bin_path: Option<PathBuf>,
    pub window_start: String,
    pub window_end: String,
    pub min_idle_secs: u64,
    pub force_idle: bool,
    pub github_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ProbeUpdateOutcome {
    UpToDate {
        current_version: String,
        latest_version: String,
    },
    Available {
        current_version: String,
        target_version: String,
        transfer_mode: String,
        idle_gate_allowed: bool,
        defer_reasons: Vec<String>,
    },
    Deferred {
        current_version: String,
        target_version: String,
        defer_reasons: Vec<String>,
    },
    Updated {
        from_version: String,
        to_version: String,
        transfer_mode: String,
        binary_path: PathBuf,
        backup_path: PathBuf,
    },
    RolledBack {
        binary_path: PathBuf,
    },
}

fn current_platform() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("linux-x86_64"),
        ("linux", "aarch64") => Ok("linux-aarch64"),
        ("macos", "aarch64") => Ok("darwin-aarch64"),
        ("macos", "x86_64") => Ok("darwin-x86_64"),
        (os, arch) => bail!("unsupported platform '{os}-{arch}'"),
    }
}

fn validate_update_url(url: &str) -> Result<()> {
    let parsed = Url::parse(url).with_context(|| format!("invalid update URL '{url}'"))?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let is_loopback = parsed.host_str().is_some_and(|h| {
                h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "[::1]"
            });
            if is_loopback {
                Ok(())
            } else {
                bail!("refusing insecure non-loopback HTTP update URL '{url}'")
            }
        }
        other => bail!("unsupported update URL scheme '{other}'"),
    }
}

async fn download_bounded(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    validate_update_url(url)?;
    let mut resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("failed downloading {url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error downloading {url}"))?;
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            bail!("downloaded payload from {url} exceeded limit");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub async fn run_probe_self_update(opts: &ProbeSelfUpdateOptions) -> Result<ProbeUpdateOutcome> {
    let target_bin = match opts.bin_path.as_ref() {
        Some(p) if p.is_absolute() => p.clone(),
        Some(p) => std::env::current_dir()?.join(p),
        None => std::env::current_exe().context("failed resolving current executable")?,
    };

    if opts.rollback {
        let restored = rollback_from_bak(&target_bin)?;
        return Ok(ProbeUpdateOutcome::RolledBack {
            binary_path: restored,
        });
    }

    let current_ver = parse_stable_semver(CARDO_VERSION)?;
    let platform = current_platform()?;
    let client = build_update_http_client(
        &format!("cardo-probe/{CARDO_VERSION}"),
        opts.proxy_url.as_deref(),
    )?;

    let releases_url = format!(
        "{}/repos/{}/releases?per_page=30",
        opts.api_base.trim_end_matches('/'),
        opts.repo.trim()
    );
    validate_update_url(&releases_url)?;

    let mut req = client
        .get(&releases_url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(ref tok) = opts.github_token
        && !tok.trim().is_empty()
    {
        req = req.bearer_auth(tok.trim());
    }
    let releases: Vec<ReleaseInfo> = req.send().await?.error_for_status()?.json().await?;
    let (release, target_ver) =
        select_latest_stable_release(&releases, opts.target_version.as_deref())?;
    if target_ver <= current_ver && opts.target_version.is_none() {
        return Ok(ProbeUpdateOutcome::UpToDate {
            current_version: current_ver.to_string(),
            latest_version: target_ver.to_string(),
        });
    }

    let manifest_asset = release
        .assets
        .iter()
        .find(|a| a.name == MANIFEST_ASSET_NAME)
        .ok_or_else(|| anyhow::anyhow!("release missing {MANIFEST_ASSET_NAME}"))?;
    let manifest_bytes = download_bounded(
        &client,
        &manifest_asset.browser_download_url,
        MAX_MANIFEST_BYTES,
    )
    .await?;
    let manifest: SignedReleaseManifest = serde_json::from_slice(&manifest_bytes)?;

    let artifact = manifest
        .artifacts
        .iter()
        .find(|a| a.component == "cardo-probe" && a.platform == platform)
        .ok_or_else(|| anyhow::anyhow!("manifest missing cardo-probe/{platform} artifact"))?;

    let cur_sha = sha256_file(&target_bin).ok().map(|(h, _)| h);
    let matching_delta = cur_sha.as_deref().and_then(|sha| {
        manifest.deltas.iter().find(|d| {
            d.component == "cardo-probe"
                && d.platform == platform
                && d.from_sha256.eq_ignore_ascii_case(sha)
        })
    });
    let transfer_mode = if matching_delta.is_some() {
        "delta"
    } else {
        "full"
    };

    let gate = evaluate_idle_gate(
        &IdleGateConfig {
            window_start_hhmm: opts.window_start.clone(),
            window_end_hhmm: opts.window_end.clone(),
            min_idle_secs: opts.min_idle_secs,
        },
        &IdleGateInput {
            active_streams: 0,
            idle_for_secs: opts.min_idle_secs,
            config_tx_active: false,
            now_hhmm: Utc::now().format("%H:%M").to_string(),
        },
    )?;
    let (idle_gate_allowed, defer_reasons) = match gate {
        IdleGateDecision::Allowed => (true, Vec::new()),
        IdleGateDecision::Deferred { reasons } => (false, reasons),
    };

    if opts.check_only {
        return Ok(ProbeUpdateOutcome::Available {
            current_version: current_ver.to_string(),
            target_version: target_ver.to_string(),
            transfer_mode: transfer_mode.to_string(),
            idle_gate_allowed,
            defer_reasons,
        });
    }

    if !opts.force_idle && !idle_gate_allowed {
        return Ok(ProbeUpdateOutcome::Deferred {
            current_version: current_ver.to_string(),
            target_version: target_ver.to_string(),
            defer_reasons,
        });
    }

    let pubkey_hex = opts
        .pubkey_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("--pubkey-hex is required for signed self-update"))?;
    verify_ed25519_pubkey_hex(pubkey_hex)?;

    let stage_dir = tempfile::tempdir()?;
    let staged_path = stage_dir.path().join("cardo-probe.staged");
    let mut applied_via = "full";

    if let Some(delta) = matching_delta
        && let Some(delta_asset) = release.assets.iter().find(|a| a.name == delta.asset_name)
    {
        let old_bytes = std::fs::read(&target_bin)?;
        let delta_bytes = download_bounded(
            &client,
            &delta_asset.browser_download_url,
            MAX_BINARY_BYTES as usize,
        )
        .await?;
        let patch_sha = sha256_hex(&delta_bytes);
        if constant_time_str_eq(&patch_sha, &delta.patch_sha256.to_ascii_lowercase())
            && apply_delta_to_staged_file(
                &old_bytes,
                &delta_bytes,
                &staged_path,
                delta.to_size,
                &delta.to_sha256,
                pubkey_hex,
                &delta.to_ed25519_sig,
                Some(&delta.patch_ed25519_sig),
            )
            .is_ok()
        {
            applied_via = "delta";
        }
    }

    if !staged_path.exists() {
        let full_asset = release
            .assets
            .iter()
            .find(|a| a.name == artifact.asset_name)
            .ok_or_else(|| anyhow::anyhow!("release missing {}", artifact.asset_name))?;
        let full_bytes = download_bounded(
            &client,
            &full_asset.browser_download_url,
            MAX_BINARY_BYTES as usize,
        )
        .await?;
        let actual_sha = sha256_hex(&full_bytes);
        if full_bytes.len() as u64 != artifact.size
            || !constant_time_str_eq(&actual_sha, &artifact.sha256.to_ascii_lowercase())
        {
            bail!("downloaded cardo-probe artifact failed size/SHA-256 verification");
        }
        verify_ed25519_hex(pubkey_hex, &full_bytes, &artifact.ed25519_sig)?;
        std::fs::write(&staged_path, &full_bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&staged_path, std::fs::Permissions::from_mode(0o755))?;
        }
        applied_via = if matching_delta.is_some() {
            "fallback_full"
        } else {
            "full"
        };
    }

    if let Some(staged_str) = staged_path.to_str()
        && let Ok(out) =
            run_cmd_with_allowlist(staged_str, &["--version"], None, 5, &[staged_str]).await
        && out.status_code != 0
    {
        bail!("staged cardo-probe --version failed");
    }

    let backup_path = stage_and_swap_binary(&staged_path, &target_bin)?;
    Ok(ProbeUpdateOutcome::Updated {
        from_version: current_ver.to_string(),
        to_version: target_ver.to_string(),
        transfer_mode: applied_via.to_string(),
        binary_path: target_bin,
        backup_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn incremental_tailer_redacts_secrets_and_handles_rotation() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("sing-box.log");
        let leaked = ["sk", "-", "supersecretprobe1234567890"].concat();
        std::fs::write(
            &log_path,
            format!("INFO started\nERROR auth failed key={leaked}\n"),
        )
        .unwrap();

        let specs = vec![LogFileSpec::parse(&format!("sing-box:{}", log_path.display())).unwrap()];
        let mut tailer = IncrementalLogTailer::new();

        let batch1 = tailer.poll_files(&specs);
        assert_eq!(batch1.len(), 2);
        assert_eq!(batch1[0].service, "sing-box");
        assert_eq!(batch1[1].severity, Severity::Warn);
        assert!(!batch1[1].message.contains(&leaked));
        assert!(batch1[1].message.contains("[REDACTED_TOKEN]"));

        // No new bytes -> empty batch
        assert!(tailer.poll_files(&specs).is_empty());

        // Append line -> incremental read only gets new line
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        use std::io::Write;
        writeln!(f, "FATAL crash detected").unwrap();
        let batch2 = tailer.poll_files(&specs);
        assert_eq!(batch2.len(), 1);
        assert_eq!(batch2[0].severity, Severity::Critical);

        // Simulate truncation / rotation
        std::fs::write(&log_path, "INFO rotated\n").unwrap();
        let batch3 = tailer.poll_files(&specs);
        assert_eq!(batch3.len(), 1);
        assert_eq!(batch3[0].message, "INFO rotated");
    }
}
