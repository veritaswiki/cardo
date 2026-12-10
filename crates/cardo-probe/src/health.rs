use crate::backoff::BackoffState;
use crate::bounded::{
    MAX_TAIL_BYTES_PER_TICK, read_file_tail_bounded, scrub_and_bound, utf8_floor_boundary,
};
use crate::tailer::LogFileSpec;
use crate::telemetry::{collect_disks, collect_services, disks_from_df_output};
use anyhow::{Context, Result, bail};
use cardo_core::anomaly::{AnomalyCluster, BoundedAnomalyRollup};
use cardo_core::crypto::{ensure_dir_0700, write_file_0600};
use cardo_core::model::{DiskUsageView, ServiceUnitStatus, Severity};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_MAX_HEALTH_LOG_BYTES: usize = MAX_TAIL_BYTES_PER_TICK;
pub const DEFAULT_MAX_EXCERPTS_PER_FILE: usize = 8;
pub const DEFAULT_MAX_EXCERPT_BYTES: usize = 512;
pub const DEFAULT_MAX_CLUSTERS_PER_FILE: usize = 16;
pub const DEFAULT_MAX_HEALTH_DISKS: usize = 64;
pub const DEFAULT_MAX_HEALTH_SERVICES: usize = 128;
pub const DEFAULT_MAX_FIELD_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct YinLogHealthSummary {
    pub service: String,
    pub path_label: String,
    pub status: Severity,
    pub lines_sampled: usize,
    pub error_lines: usize,
    pub warn_lines: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected_reason: Option<String>,
    #[serde(default)]
    pub recent_excerpts: Vec<String>,
    #[serde(default)]
    pub dropped_clusters: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anomaly_clusters: Vec<AnomalyCluster>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct YinHealthSnapshot {
    pub node_id: String,
    pub role: String,
    pub generated_at: DateTime<Utc>,
    pub overall: Severity,
    #[serde(default)]
    pub disks: Vec<DiskUsageView>,
    #[serde(default)]
    pub services: Vec<ServiceUnitStatus>,
    #[serde(default)]
    pub logs: Vec<YinLogHealthSummary>,
    pub backoff_failures: u32,
    pub backoff_next_retry_secs: u64,
}

#[derive(Debug, Clone)]
pub struct YinHealthProbeConfig {
    pub node_id: String,
    pub role: String,
    pub log_specs: Vec<LogFileSpec>,
    pub systemd_units: Vec<String>,
    pub max_log_bytes_per_file: usize,
    pub max_excerpts_per_file: usize,
    pub max_excerpt_bytes: usize,
    pub max_clusters_per_file: usize,
    pub max_disks: usize,
    pub max_services: usize,
}

impl YinHealthProbeConfig {
    pub fn new(node_id: impl Into<String>, role: impl Into<String>) -> Self {
        Self {
            node_id: node_id.into(),
            role: role.into(),
            log_specs: Vec::new(),
            systemd_units: Vec::new(),
            max_log_bytes_per_file: DEFAULT_MAX_HEALTH_LOG_BYTES,
            max_excerpts_per_file: DEFAULT_MAX_EXCERPTS_PER_FILE,
            max_excerpt_bytes: DEFAULT_MAX_EXCERPT_BYTES,
            max_clusters_per_file: DEFAULT_MAX_CLUSTERS_PER_FILE,
            max_disks: DEFAULT_MAX_HEALTH_DISKS,
            max_services: DEFAULT_MAX_HEALTH_SERVICES,
        }
    }
}

#[derive(Debug, Clone)]
pub struct YinHealthProbeEngine {
    config: YinHealthProbeConfig,
    backoff: BackoffState,
}

impl YinHealthProbeEngine {
    pub fn new(config: YinHealthProbeConfig, interval_secs: u64, max_backoff_secs: u64) -> Self {
        Self {
            config,
            backoff: BackoffState::new(interval_secs, max_backoff_secs),
        }
    }

    pub fn backoff(&self) -> &BackoffState {
        &self.backoff
    }

    pub fn record_probe_success(&mut self) -> Duration {
        self.backoff.on_success()
    }

    pub fn record_probe_failure(&mut self) -> Duration {
        self.backoff.on_failure()
    }

    pub async fn probe_once(&self) -> YinHealthSnapshot {
        let (disks, services, logs) = tokio::join!(
            collect_disks(),
            collect_services(&self.config.systemd_units),
            self.probe_log_specs(),
        );
        self.assemble_snapshot(disks, services, logs)
    }

    pub async fn probe_from_sources(
        &self,
        df_stdout: Option<&str>,
        services: Vec<ServiceUnitStatus>,
    ) -> YinHealthSnapshot {
        let disks = df_stdout.map(disks_from_df_output).unwrap_or_default();
        let logs = self.probe_log_specs().await;
        self.assemble_snapshot(disks, services, logs)
    }

    pub async fn persist_snapshot_atomic(
        &self,
        state_dir: &Path,
        file_name: &str,
        snapshot: &YinHealthSnapshot,
    ) -> Result<PathBuf> {
        let clean_name = file_name.trim();
        if clean_name.is_empty()
            || clean_name.contains('/')
            || clean_name.contains('\\')
            || clean_name.contains("..")
            || clean_name.chars().any(char::is_control)
        {
            bail!("invalid snapshot file name");
        }
        if let Ok(meta) = tokio::fs::symlink_metadata(state_dir).await
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            bail!("refusing to persist snapshot into symlink or non-directory");
        }
        let target_path = state_dir.join(clean_name);
        if let Ok(meta) = tokio::fs::symlink_metadata(&target_path).await
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            bail!("refusing to overwrite symlink or non-regular snapshot target");
        }
        let payload = serde_json::to_vec_pretty(snapshot)
            .context("failed serializing Yin health snapshot")?;
        let dir_owned = state_dir.to_path_buf();
        let target_owned = target_path.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            ensure_dir_0700(&dir_owned)?;
            write_file_0600(&target_owned, &payload)?;
            Ok(())
        })
        .await
        .context("snapshot persistence task panicked")??;
        Ok(target_path)
    }

    async fn probe_log_specs(&self) -> Vec<YinLogHealthSummary> {
        let mut summaries = Vec::with_capacity(self.config.log_specs.len());
        for spec in &self.config.log_specs {
            let summary = probe_log_file_bounded(
                spec,
                self.config.max_log_bytes_per_file,
                self.config.max_excerpts_per_file,
                self.config.max_excerpt_bytes,
                self.config.max_clusters_per_file,
            )
            .await;
            summaries.push(summary);
        }
        summaries
    }

    fn assemble_snapshot(
        &self,
        disks: Vec<DiskUsageView>,
        services: Vec<ServiceUnitStatus>,
        logs: Vec<YinLogHealthSummary>,
    ) -> YinHealthSnapshot {
        let mut bounded_disks: Vec<DiskUsageView> = disks
            .into_iter()
            .take(self.config.max_disks.max(1))
            .map(|mut d| {
                d.mount = scrub_and_bound(&d.mount, DEFAULT_MAX_FIELD_BYTES);
                d.filesystem = scrub_and_bound(&d.filesystem, DEFAULT_MAX_FIELD_BYTES);
                d
            })
            .collect();
        bounded_disks.sort_by(|a, b| a.mount.cmp(&b.mount));

        let mut bounded_services: Vec<ServiceUnitStatus> = services
            .into_iter()
            .take(self.config.max_services.max(1))
            .map(|mut s| {
                s.name = scrub_and_bound(&s.name, DEFAULT_MAX_FIELD_BYTES);
                s.scope = scrub_and_bound(&s.scope, DEFAULT_MAX_FIELD_BYTES);
                s.state = scrub_and_bound(&s.state, DEFAULT_MAX_FIELD_BYTES);
                s
            })
            .collect();
        bounded_services.sort_by(|a, b| a.name.cmp(&b.name));

        let mut overall = Severity::Ok;
        for d in &bounded_disks {
            overall = Severity::max_severity(overall, d.severity);
        }
        for s in &bounded_services {
            if !s.active {
                overall = Severity::max_severity(overall, Severity::Warn);
            }
        }
        for l in &logs {
            overall = Severity::max_severity(overall, l.status);
        }

        YinHealthSnapshot {
            node_id: scrub_and_bound(&self.config.node_id, DEFAULT_MAX_FIELD_BYTES),
            role: scrub_and_bound(&self.config.role, DEFAULT_MAX_FIELD_BYTES),
            generated_at: Utc::now(),
            overall,
            disks: bounded_disks,
            services: bounded_services,
            logs,
            backoff_failures: self.backoff.consecutive_failures(),
            backoff_next_retry_secs: self.backoff.next_retry_secs(),
        }
    }
}

fn leading_utf8_char_boundary(buf: &[u8]) -> usize {
    let mut start = 0usize;
    while start < buf.len()
        && start < 4
        && buf
            .get(start)
            .copied()
            .is_some_and(|b| (b & 0b1100_0000) == 0b1000_0000)
    {
        start += 1;
    }
    start
}

async fn probe_log_file_bounded(
    spec: &LogFileSpec,
    max_bytes: usize,
    max_excerpts: usize,
    max_excerpt_bytes: usize,
    max_clusters: usize,
) -> YinLogHealthSummary {
    let service = scrub_and_bound(&spec.service, DEFAULT_MAX_FIELD_BYTES);
    let path_label = spec
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| scrub_and_bound(n, DEFAULT_MAX_FIELD_BYTES))
        .unwrap_or_else(|| "log".to_string());

    let (bytes, truncated) = match read_file_tail_bounded(&spec.path, max_bytes).await {
        Ok(res) => res,
        Err(err) => {
            return YinLogHealthSummary {
                service,
                path_label,
                status: Severity::Warn,
                lines_sampled: 0,
                error_lines: 0,
                warn_lines: 0,
                truncated: false,
                rejected_reason: Some(scrub_and_bound(&err.to_string(), DEFAULT_MAX_FIELD_BYTES)),
                recent_excerpts: Vec::new(),
                dropped_clusters: 0,
                anomaly_clusters: Vec::new(),
            };
        }
    };

    let start = if truncated {
        leading_utf8_char_boundary(&bytes)
    } else {
        0
    };
    let tail_slice = bytes.get(start..).unwrap_or_default();
    let valid_len = utf8_floor_boundary(tail_slice);
    let bounded_slice = tail_slice.get(..valid_len).unwrap_or_default();
    let text = String::from_utf8_lossy(bounded_slice);

    let mut lines_sampled = 0usize;
    let mut error_lines = 0usize;
    let mut warn_lines = 0usize;
    let mut rollup = BoundedAnomalyRollup::new(max_clusters, max_excerpts, max_excerpt_bytes);
    let sampled_at = Utc::now();

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        lines_sampled = lines_sampled.saturating_add(1);
        let sev = rollup.ingest(&service, trimmed, sampled_at);
        match sev {
            Severity::Critical => error_lines = error_lines.saturating_add(1),
            Severity::Warn => warn_lines = warn_lines.saturating_add(1),
            _ => {}
        }
    }

    let status = if error_lines > 0 {
        Severity::Critical
    } else if warn_lines > 0 {
        Severity::Warn
    } else {
        Severity::Ok
    };

    let recent_excerpts = rollup.recent_excerpts();
    let summary = rollup.summary();

    YinLogHealthSummary {
        service,
        path_label,
        status,
        lines_sampled,
        error_lines,
        warn_lines,
        truncated,
        rejected_reason: None,
        recent_excerpts,
        dropped_clusters: summary.dropped_clusters,
        anomaly_clusters: summary.clusters,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn yin_health_probe_rejects_symlink_log_and_symlink_persist_target() {
        let tmp = tempfile::tempdir().unwrap();
        let target_log = tmp.path().join("real.log");
        let link_log = tmp.path().join("alias.log");
        let canary = ["sk", "-", "symlinkcanarysecret1234567890"].concat();
        std::fs::write(&target_log, format!("ERROR leaked={canary}\n")).unwrap();
        std::os::unix::fs::symlink(&target_log, &link_log).unwrap();

        let mut cfg = YinHealthProbeConfig::new("edge-sym", "edge");
        cfg.log_specs = vec![LogFileSpec::parse(&format!("sym:{}", link_log.display())).unwrap()];
        let engine = YinHealthProbeEngine::new(cfg, 15, 120);

        let snap = engine.probe_from_sources(None, Vec::new()).await;
        assert_eq!(snap.overall, Severity::Warn);
        assert_eq!(snap.logs.len(), 1);
        assert_eq!(snap.logs[0].lines_sampled, 0);
        assert!(snap.logs[0].recent_excerpts.is_empty());
        assert!(
            snap.logs[0]
                .rejected_reason
                .as_deref()
                .is_some_and(|r| r.contains("symlink"))
        );

        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let snap_link = state_dir.join("health.json");
        std::os::unix::fs::symlink(&target_log, &snap_link).unwrap();
        let persist_err = engine
            .persist_snapshot_atomic(&state_dir, "health.json", &snap)
            .await
            .unwrap_err();
        assert!(persist_err.to_string().contains("symlink"));
    }

    #[tokio::test]
    async fn yin_health_probe_enforces_bounded_reads_utf8_boundaries_and_redaction_canaries() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("oversized-utf8.log");

        let api_canary = ["sk", "-", "probeyincanarysecret9876543210"].concat();
        let gh_canary = ["ghp_", "0123456789abcdef0123456789abcdef"].concat();
        let email_canary = ["ops", "example.com"].join("@");

        let mut body = "汉🦀".repeat(512);
        body.push('\n');
        body.push_str(&format!(
            "WARN auth token={api_canary} gh={gh_canary} user={email_canary}\n"
        ));
        body.push_str("ERROR 中文边界🦀 failure detected\n");
        std::fs::write(&log_path, &body).unwrap();

        let mut cfg = YinHealthProbeConfig::new("edge-01", "relay");
        cfg.log_specs = vec![LogFileSpec::parse(&format!("svc-a:{}", log_path.display())).unwrap()];
        cfg.max_log_bytes_per_file = 513;
        cfg.max_excerpts_per_file = 4;
        cfg.max_excerpt_bytes = 256;

        let df_sample = "Filesystem 1B-blocks Used Available Capacity Mounted on\n\
            /dev/vda1 107374182400 85899345920 21474836480 80% /\n";
        let services = vec![ServiceUnitStatus {
            name: "cardo-probe".to_string(),
            scope: "system".to_string(),
            active: true,
            state: "active".to_string(),
            memory_mib: Some(6.5),
            latency_ms: Some(1),
        }];

        let mut engine = YinHealthProbeEngine::new(cfg, 15, 120);
        assert_eq!(engine.record_probe_failure().as_secs(), 15);
        assert_eq!(engine.backoff().consecutive_failures(), 1);

        let snap = engine.probe_from_sources(Some(df_sample), services).await;
        assert_eq!(snap.overall, Severity::Critical);
        assert_eq!(snap.disks.len(), 1);
        assert_eq!(snap.disks[0].severity, Severity::Warn);
        assert_eq!(snap.backoff_failures, 1);
        assert_eq!(snap.backoff_next_retry_secs, 30);

        let log_sum = &snap.logs[0];
        assert!(log_sum.truncated);
        assert_eq!(log_sum.status, Severity::Critical);
        assert!(log_sum.error_lines >= 1);
        assert!(log_sum.warn_lines >= 1);
        for excerpt in &log_sum.recent_excerpts {
            assert!(!excerpt.contains(&api_canary));
            assert!(!excerpt.contains(&gh_canary));
            assert!(!excerpt.contains(&email_canary));
            assert!(!excerpt.contains('\u{FFFD}'));
            assert!(excerpt.len() <= 256);
        }

        let state_dir = tmp.path().join("yin-state");
        let written = engine
            .persist_snapshot_atomic(&state_dir, "yin-health.json", &snap)
            .await
            .unwrap();
        let disk_json = std::fs::read_to_string(&written).unwrap();
        assert!(!disk_json.contains(&api_canary));
        assert!(!disk_json.contains(&gh_canary));
        assert!(!disk_json.contains(&email_canary));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777;
            let file_mode = std::fs::metadata(&written).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        assert_eq!(engine.record_probe_success().as_secs(), 15);
        assert_eq!(engine.backoff().consecutive_failures(), 0);
    }

    #[tokio::test]
    async fn yin_health_probe_clusters_error_storms_with_bounded_memory_and_redaction() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("storm.log");
        let canary = ["sk", "-", "probeclusterstormcanary987654"].concat();
        let mut body = String::new();
        for i in 0..80 {
            body.push_str(&format!(
                "ERROR 2026-12-09T12:00:00Z upstream 198.51.100.{}:443 timeout {}ms token={canary}\n",
                (i % 200) + 1,
                100 + i
            ));
        }
        for i in 0..20 {
            body.push_str(&format!("WARN distinct-warn-kind-{i:02} retry={i}\n"));
        }
        std::fs::write(&log_path, &body).unwrap();

        let mut cfg = YinHealthProbeConfig::new("edge-storm", "relay");
        cfg.log_specs = vec![LogFileSpec::parse(&format!("relay:{}", log_path.display())).unwrap()];
        cfg.max_clusters_per_file = 4;
        cfg.max_excerpts_per_file = 6;
        cfg.max_excerpt_bytes = 192;

        let engine = YinHealthProbeEngine::new(cfg, 15, 120);
        let snap = engine.probe_from_sources(None, Vec::new()).await;
        assert_eq!(snap.overall, Severity::Critical);
        assert_eq!(snap.logs.len(), 1);
        let log = &snap.logs[0];
        assert_eq!(log.error_lines, 80);
        assert_eq!(log.warn_lines, 20);
        assert_eq!(log.recent_excerpts.len(), 6);
        assert_eq!(log.anomaly_clusters.len(), 4);
        assert!(log.dropped_clusters >= 16);
        assert_eq!(log.anomaly_clusters[0].severity, Severity::Critical);
        assert_eq!(log.anomaly_clusters[0].count, 80);
        for cluster in &log.anomaly_clusters {
            assert!(!cluster.pattern.contains(&canary));
            assert!(!cluster.sample.contains(&canary));
            assert!(cluster.sample.len() <= 192);
        }
    }
}
