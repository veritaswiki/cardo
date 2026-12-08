use anyhow::{Result, bail};
use async_trait::async_trait;
use cardo_core::CARDO_VERSION;
use cardo_core::config::{LedgerConfig, resolve_data_path};
#[cfg_attr(target_os = "android", allow(unused_imports))]
use cardo_core::exec::run_cmd;
use cardo_core::model::{
    DiagnosticBundle, ErrorClass, LogEntry, LogQuery, LogsResponse, ProbeLogBatch, Severity,
    StreamEvent, StreamKind, log_entry_is_error, matches_log_query,
};
use cardo_core::module::{
    Capability, CapabilityGuard, LedgerSlot, ModuleManifest, RuntimeContext, SandboxGuard,
    SlotHealth, VaultRefSlot,
};
#[cfg_attr(target_os = "android", allow(unused_imports))]
use cardo_core::telemetry::is_valid_unit_name;
use chrono::Utc;
use std::collections::{BTreeSet, HashSet, VecDeque};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};

const MAX_LOG_RING_ENTRIES: usize = 10_000;
const TAIL_READ_BYTES: u64 = 128 * 1024;
const MAX_TAIL_LINES_PER_FILE: usize = 200;
const MAX_LOG_LINE_BYTES: usize = 4096;
const MAX_PROBE_NODE_ID_BYTES: usize = 128;
const MAX_PROBE_SERVICE_BYTES: usize = 128;
const TRUNCATED_SUFFIX: &str = "...[truncated]";

pub struct DefaultLedger {
    manifest: ModuleManifest,
    guard: CapabilityGuard,
    config: LedgerConfig,
    data_dir: PathBuf,
    node_id: String,
    vault: Arc<dyn VaultRefSlot>,
    next_id: AtomicI64,
    entries: Mutex<VecDeque<LogEntry>>,
}

impl DefaultLedger {
    pub fn new(
        manifest: ModuleManifest,
        config: LedgerConfig,
        data_dir: PathBuf,
        node_id: String,
        vault: Arc<dyn VaultRefSlot>,
    ) -> Self {
        let guard = CapabilityGuard::from_manifest(&manifest);
        Self {
            manifest,
            guard,
            config,
            data_dir,
            node_id,
            vault,
            next_id: AtomicI64::new(1),
            entries: Mutex::new(VecDeque::with_capacity(256)),
        }
    }

    fn alloc_id(&self) -> i64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn push_entry(&self, entry: LogEntry) -> Result<()> {
        let mut ring = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger entries lock poisoned"))?;
        if ring.len() >= MAX_LOG_RING_ENTRIES {
            ring.pop_front();
        }
        ring.push_back(entry);
        Ok(())
    }

    async fn collect_tail_file_entries(&self) -> Vec<LogEntry> {
        let mut out = Vec::new();
        for src in &self.config.tail_files {
            let path = resolve_data_path(&self.data_dir, &src.path.to_string_lossy());
            let Ok((lines, modified)) =
                tail_file_lines(&path, TAIL_READ_BYTES, MAX_TAIL_LINES_PER_FILE).await
            else {
                continue;
            };
            let ts = modified
                .map(chrono::DateTime::<Utc>::from)
                .unwrap_or_else(Utc::now);
            for (idx, line) in lines.into_iter().enumerate() {
                let redacted = self.vault.redact_text(&line);
                let severity = Severity::infer_from_log_line(&redacted);
                out.push(LogEntry {
                    id: Some((idx + 1) as i64),
                    ts,
                    req_id: None,
                    source: format!("file:{}", src.id),
                    node_id: Some(self.node_id.clone()),
                    service: Some(src.service.clone()),
                    kind: StreamKind::FileLog,
                    severity,
                    status: None,
                    err_class: ErrorClass::None,
                    ttft_ms: None,
                    total_ms: None,
                    bytes: None,
                    message: redacted,
                    workspace_id: Some("default".to_string()),
                });
            }
        }
        out
    }

    async fn collect_systemd_entries(&self, query: &LogQuery) -> Vec<LogEntry> {
        if self.config.allowed_systemd_units.is_empty() {
            return Vec::new();
        }
        let explicitly_requested = query.kind == Some(StreamKind::SystemdLog)
            || query
                .service
                .as_deref()
                .is_some_and(|svc| self.config.allowed_systemd_units.iter().any(|u| u == svc))
            || query
                .source
                .as_deref()
                .is_some_and(|src| src == "systemd" || src.starts_with("systemd:"));
        if !explicitly_requested {
            return Vec::new();
        }
        #[cfg(target_os = "android")]
        {
            let _ = query;
            return Vec::new();
        }
        #[cfg(not(target_os = "android"))]
        {
            let units: Vec<&String> = self
                .config
                .allowed_systemd_units
                .iter()
                .filter(|u| is_valid_unit_name(u))
                .filter(|u| query.service.as_deref().is_none_or(|svc| svc == u.as_str()))
                .collect();

            let count_str = query.limit.clamp(10, 200).to_string();
            let mut out = Vec::new();
            let now = Utc::now();
            for unit in units {
                let args = ["--no-pager", "-n", &count_str, "-u", unit.as_str()];
                let Ok(res) = run_cmd("journalctl", &args, None, 3).await else {
                    continue;
                };
                if res.status_code != 0 {
                    continue;
                }
                for (idx, line) in res.stdout.lines().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let bounded =
                        truncate_utf8_bytes(trimmed, MAX_LOG_LINE_BYTES, TRUNCATED_SUFFIX);
                    let redacted = self.vault.redact_text(&bounded);
                    let severity = Severity::infer_from_log_line(&redacted);
                    out.push(LogEntry {
                        id: Some((idx + 1) as i64),
                        ts: now,
                        req_id: None,
                        source: format!("systemd:{unit}"),
                        node_id: Some(self.node_id.clone()),
                        service: Some(unit.clone()),
                        kind: StreamKind::SystemdLog,
                        severity,
                        status: None,
                        err_class: ErrorClass::None,
                        ttft_ms: None,
                        total_ms: None,
                        bytes: None,
                        message: redacted,
                        workspace_id: Some("default".to_string()),
                    });
                }
            }
            out
        }
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize, suffix: &str) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    let prefix = s.get(..end).unwrap_or("");
    let mut out = String::with_capacity(prefix.len() + suffix.len());
    out.push_str(prefix);
    out.push_str(suffix);
    out
}

async fn tail_file_lines(
    path: &Path,
    max_bytes: u64,
    max_lines: usize,
) -> Result<(Vec<String>, Option<SystemTime>)> {
    let link_meta = tokio::fs::symlink_metadata(path).await?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        bail!("tail log source must be a regular non-symlink file");
    }
    let mut file = File::open(path).await?;
    let opened_meta = file.metadata().await?;
    if !opened_meta.file_type().is_file() {
        bail!("opened tail log source is not a regular file");
    }
    #[cfg(unix)]
    if link_meta.dev() != opened_meta.dev() || link_meta.ino() != opened_meta.ino() {
        bail!("tail log source changed between metadata check and open");
    }
    let modified = opened_meta.modified().ok();
    let len = opened_meta.len();
    let truncated_head = len > max_bytes;
    if truncated_head {
        file.seek(SeekFrom::Start(len - max_bytes)).await?;
    }
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf).await?;
    let slice = if truncated_head {
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => buf.get(pos + 1..).unwrap_or(&[]),
            None => &[],
        }
    } else {
        buf.as_slice()
    };
    let text = String::from_utf8_lossy(slice);
    let mut lines: Vec<String> = text
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.is_empty())
        .map(|l| truncate_utf8_bytes(l, MAX_LOG_LINE_BYTES, TRUNCATED_SUFFIX))
        .collect();
    if lines.len() > max_lines {
        let start = lines.len() - max_lines;
        lines = lines.split_off(start);
    }
    Ok((lines, modified))
}

#[async_trait]
impl LedgerSlot for DefaultLedger {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        if self.guard.check_capability(Capability::ReadLogs).is_err() {
            return SlotHealth::Degraded {
                reason: "missing ReadLogs capability".to_string(),
            };
        }
        SlotHealth::Healthy
    }

    fn record_pulse(&self, mut event: StreamEvent) -> Result<()> {
        self.guard
            .check_capability(Capability::WriteLogs)
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        event.redacted_summary = self.vault.redact_text(&event.redacted_summary);

        let entry = LogEntry {
            id: Some(self.alloc_id()),
            ts: event.ts,
            req_id: Some(event.req_id.clone()),
            source: event.source.clone(),
            node_id: Some(self.node_id.clone()),
            service: event.endpoint_id.clone(),
            kind: event.kind,
            severity: event.severity,
            status: event.status,
            err_class: event.err_class,
            ttft_ms: event.ttft_ms,
            total_ms: event.total_ms,
            bytes: event.bytes,
            message: event.redacted_summary.clone(),
            workspace_id: Some("default".to_string()),
        };

        self.push_entry(entry)
    }

    fn ingest_probe_logs(&self, batch: ProbeLogBatch) -> Result<usize> {
        self.guard
            .check_capability(Capability::WriteLogs)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if !self.config.accept_probe_logs {
            bail!("probe log ingestion is disabled in ledger configuration");
        }
        let raw_node_id = batch.node_id.trim();
        if raw_node_id.is_empty() {
            bail!("probe log batch node_id must not be empty");
        }
        let node_id = truncate_utf8_bytes(raw_node_id, MAX_PROBE_NODE_ID_BYTES, "");

        let mut ingested = 0usize;
        for rec in batch.records {
            let service = truncate_utf8_bytes(rec.service.trim(), MAX_PROBE_SERVICE_BYTES, "");
            let bounded_msg =
                truncate_utf8_bytes(&rec.message, MAX_LOG_LINE_BYTES, TRUNCATED_SUFFIX);
            let redacted = self.vault.redact_text(&bounded_msg);
            self.push_entry(LogEntry {
                id: Some(self.alloc_id()),
                ts: rec.ts,
                req_id: None,
                source: format!("probe:{node_id}"),
                node_id: Some(node_id.clone()),
                service: Some(service),
                kind: StreamKind::ProbeLog,
                severity: rec.severity,
                status: None,
                err_class: ErrorClass::None,
                ttft_ms: None,
                total_ms: None,
                bytes: None,
                message: redacted,
                workspace_id: Some("default".to_string()),
            })?;
            ingested += 1;
        }
        Ok(ingested)
    }

    async fn query_logs(&self, query: &LogQuery) -> Result<LogsResponse> {
        self.guard
            .check_capability(Capability::ReadLogs)
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        let mut all: Vec<LogEntry> = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger entries lock poisoned"))?
            .iter()
            .cloned()
            .collect();

        all.extend(self.collect_tail_file_entries().await);
        all.extend(self.collect_systemd_entries(query).await);

        let mut sources: BTreeSet<String> = BTreeSet::new();
        for entry in &all {
            sources.insert(entry.source.clone());
        }

        let mut matched: Vec<LogEntry> = all
            .into_iter()
            .filter(|e| matches_log_query(e, query))
            .collect();

        matched.sort_by(|a, b| b.ts.cmp(&a.ts).then_with(|| b.id.cmp(&a.id)));

        let max_limit = self.config.max_query_limit.max(1);
        let limit = query.limit.min(max_limit).max(1);
        let total_matched = matched.len();
        let truncated = total_matched > limit;
        matched.truncate(limit);

        Ok(LogsResponse {
            generated_at: Utc::now(),
            total_matched,
            truncated,
            available_sources: sources.into_iter().collect(),
            entries: matched,
        })
    }

    async fn export_diagnostics(&self, ctx: &RuntimeContext) -> Result<DiagnosticBundle> {
        self.guard
            .check_capability(Capability::ReadLogs)
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        let err_query = LogQuery {
            only_errors: true,
            limit: 100,
            ..Default::default()
        };
        let mut recent_errors = Vec::new();
        let mut seen_errors = HashSet::new();
        let local_errors = self.query_logs(&err_query).await?.entries;
        for log in local_errors.into_iter().chain(
            ctx.recent_logs
                .iter()
                .filter(|e| log_entry_is_error(e))
                .cloned(),
        ) {
            let mut clean = log;
            clean.message = self.vault.redact_text(&clean.message);
            if seen_errors.insert(clean.dedup_key()) {
                recent_errors.push(clean);
            }
        }
        recent_errors.sort_by(|a, b| b.ts.cmp(&a.ts).then_with(|| b.id.cmp(&a.id)));
        recent_errors.truncate(100);

        let mut recent_pulses: Vec<StreamEvent> = Vec::new();
        let mut seen_pulses: HashSet<(i64, String, String, String)> = HashSet::new();
        let local_pulses: Vec<StreamEvent> = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger entries lock poisoned"))?
            .iter()
            .filter(|e| matches!(e.kind, StreamKind::GatewayPulse | StreamKind::AuditEvent))
            .map(|e| StreamEvent {
                ts: e.ts,
                req_id: e.req_id.clone().unwrap_or_default(),
                source: e.source.clone(),
                endpoint_id: e.service.clone(),
                kind: e.kind,
                severity: e.severity,
                status: e.status,
                err_class: e.err_class,
                ttft_ms: e.ttft_ms,
                total_ms: e.total_ms,
                bytes: e.bytes,
                redacted_summary: e.message.clone(),
            })
            .collect();

        for mut p in ctx.recent_pulses.iter().cloned().chain(local_pulses) {
            p.redacted_summary = self.vault.redact_text(&p.redacted_summary);
            let key = (
                p.ts.timestamp_millis(),
                p.req_id.clone(),
                p.source.clone(),
                p.redacted_summary.clone(),
            );
            if seen_pulses.insert(key) {
                recent_pulses.push(p);
            }
        }
        recent_pulses.sort_by_key(|a| std::cmp::Reverse(a.ts));
        recent_pulses.truncate(100);

        let mut alerts = ctx
            .hub_snapshot
            .as_ref()
            .map(|h| h.alerts.clone())
            .unwrap_or_default();
        for a in &mut alerts {
            a.title = self.vault.redact_text(&a.title);
            a.detail = self.vault.redact_text(&a.detail);
        }

        let mut nodes = ctx
            .network_snapshot
            .as_ref()
            .map(|n| n.nodes.clone())
            .unwrap_or_default();
        for n in &mut nodes {
            if let Some(ref err) = n.error {
                n.error = Some(self.vault.redact_text(err));
            }
        }

        let mut overall = ctx
            .hub_snapshot
            .as_ref()
            .map(|h| h.overall)
            .unwrap_or(Severity::Ok);
        for e in &recent_errors {
            overall = Severity::max_severity(overall, e.severity);
        }

        Ok(DiagnosticBundle {
            generated_at: Utc::now(),
            cardo_version: CARDO_VERSION.to_string(),
            overall,
            active_streams: ctx.active_streams,
            dropped_events: ctx.dropped_events,
            config_sha256: ctx.config.canonical_sha256().unwrap_or_default(),
            alerts,
            nodes,
            modules: ctx.modules.clone(),
            recent_errors,
            recent_pulses,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_ref::DefaultVaultRef;
    use cardo_core::config::{CardoConfig, LogFileSource, VaultConfig};
    use cardo_core::crypto::{sha256_hex, write_file_0600};
    use cardo_core::model::ProbeLogRecord;
    use cardo_core::module::SlotKind;

    fn test_manifest(slot: SlotKind, caps: Vec<Capability>) -> ModuleManifest {
        ModuleManifest {
            id: format!("cardo.test.{}", slot.as_str()),
            version: "0.1.0".to_string(),
            slot,
            sha256: sha256_hex(slot.as_str().as_bytes()),
            ed25519_sig: String::new(),
            capabilities: caps,
            description: "test".to_string(),
            builtin: true,
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn redacts_probe_logs_pulses_tailed_files_filters_queries_and_exports_diagnostics() {
        let dir = tempfile::tempdir().unwrap();
        let log_file = dir.path().join("audit.log");
        let leaked_tok = ["sk", "-", "supersecretkey12345678"].concat();
        let leaked_email = ["ops", "cardo.example"].join("@");
        write_file_0600(
            &log_file,
            format!("INFO started\nERROR failed auth for {leaked_email} token={leaked_tok}\n")
                .as_bytes(),
        )
        .unwrap();

        let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
            test_manifest(
                SlotKind::VaultRef,
                vec![Capability::ReadConfig, Capability::ReadSecretsRef],
            ),
            VaultConfig {
                enforce_mode_0600: true,
                extra_redact_patterns: vec!["PROBE_SECRET_[0-9]{6}".to_string()],
                named_secrets: Default::default(),
            },
        ));

        let cfg = LedgerConfig {
            sqlite_path: None,
            retention_days: 7,
            max_query_limit: 50,
            allowed_systemd_units: Vec::new(),
            tail_files: vec![LogFileSource {
                id: "audit".to_string(),
                service: "cardo".to_string(),
                path: log_file,
            }],
            accept_probe_logs: true,
        };

        let ledger = DefaultLedger::new(
            test_manifest(
                SlotKind::Ledger,
                vec![
                    Capability::ReadConfig,
                    Capability::ReadLogs,
                    Capability::WriteLogs,
                ],
            ),
            cfg,
            dir.path().to_path_buf(),
            "hub-local".to_string(),
            vault,
        );

        let now = Utc::now();
        ledger
            .record_pulse(StreamEvent {
                ts: now,
                req_id: "req-403".to_string(),
                source: "ai_pipe".to_string(),
                endpoint_id: Some("nmem-local".to_string()),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Warn,
                status: Some(403),
                err_class: ErrorClass::PolicyBlocked,
                ttft_ms: Some(4),
                total_ms: Some(5),
                bytes: Some(128),
                redacted_summary: format!("blocked Bearer {leaked_tok} on memory_delete"),
            })
            .unwrap();

        let count = ledger
            .ingest_probe_logs(ProbeLogBatch {
                node_id: "edge-1".to_string(),
                sent_at: now,
                records: vec![
                    ProbeLogRecord {
                        ts: now,
                        service: "sing-box".to_string(),
                        severity: Severity::Critical,
                        message: "upstream timeout with PROBE_SECRET_987654".to_string(),
                    },
                    ProbeLogRecord {
                        ts: now,
                        service: "sing-box".to_string(),
                        severity: Severity::Ok,
                        message: "tunnel healthy".to_string(),
                    },
                ],
            })
            .unwrap();
        assert_eq!(count, 2);

        let errs = ledger
            .query_logs(&LogQuery {
                only_errors: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(errs.total_matched, 3);
        for e in &errs.entries {
            assert!(!e.message.contains(&leaked_tok));
            assert!(!e.message.contains(&leaked_email));
            assert!(!e.message.contains("987654"));
        }

        let edge_only = ledger
            .query_logs(&LogQuery {
                node_id: Some("edge-1".to_string()),
                keyword: Some("timeout".to_string()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(edge_only.total_matched, 1);
        assert!(edge_only.entries[0].message.contains("[REDACTED_CUSTOM]"));

        let ctx = RuntimeContext {
            config: CardoConfig::default(),
            active_streams: 1,
            dropped_events: 0,
            hub_snapshot: None,
            network_snapshot: None,
            ai_connect_snapshot: None,
            recent_logs: Vec::new(),
            recent_pulses: Vec::new(),
            modules: Vec::new(),
        };
        let bundle = ledger.export_diagnostics(&ctx).await.unwrap();
        assert_eq!(bundle.overall, Severity::Critical);
        assert_eq!(bundle.recent_errors.len(), 3);
        assert_eq!(bundle.recent_pulses.len(), 1);
        let serialized = serde_json::to_string(&bundle).unwrap();
        assert!(!serialized.contains(&leaked_tok));
        assert!(!serialized.contains(&leaked_email));
        assert!(!serialized.contains("987654"));
    }

    #[tokio::test]
    async fn ledger_ring_buffer_bounds_and_extreme_query_limits_never_panic() {
        let dir = tempfile::tempdir().unwrap();
        let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
            test_manifest(
                SlotKind::VaultRef,
                vec![Capability::ReadConfig, Capability::ReadSecretsRef],
            ),
            VaultConfig::default(),
        ));
        let ledger = DefaultLedger::new(
            test_manifest(
                SlotKind::Ledger,
                vec![
                    Capability::ReadConfig,
                    Capability::ReadLogs,
                    Capability::WriteLogs,
                ],
            ),
            LedgerConfig {
                max_query_limit: 4,
                ..LedgerConfig::default()
            },
            dir.path().to_path_buf(),
            "hub-local".to_string(),
            vault,
        );

        let now = Utc::now();
        for i in 0..10u64 {
            ledger
                .record_pulse(StreamEvent {
                    ts: now,
                    req_id: format!("req-ring-{i}"),
                    source: "ledger:ring".to_string(),
                    endpoint_id: None,
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Ok,
                    status: Some(200),
                    err_class: ErrorClass::None,
                    ttft_ms: Some(1),
                    total_ms: Some(2),
                    bytes: Some(8),
                    redacted_summary: format!("entry {i}"),
                })
                .unwrap();
        }

        let all = ledger
            .query_logs(&LogQuery {
                limit: usize::MAX,
                ..LogQuery::default()
            })
            .await
            .unwrap();
        assert!(
            all.entries.len() <= 4,
            "query_logs must clamp to max_query_limit"
        );

        let zero = ledger
            .query_logs(&LogQuery {
                limit: 0,
                ..LogQuery::default()
            })
            .await
            .unwrap();
        assert!(zero.entries.len() <= 4);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tail_file_lines_bounds_read_discards_split_utf8_and_skips_non_regular_files() {
        let dir = tempfile::tempdir().unwrap();

        assert!(
            tail_file_lines(dir.path(), TAIL_READ_BYTES, 50)
                .await
                .is_err()
        );

        let log_path = dir.path().join("utf8-large.log");
        let unit_line = "INFO 节点同步完成-🔥-status=ok\n";
        let mut content = String::with_capacity(200 * 1024);
        let mut idx = 0usize;
        while content.len() < 160 * 1024 {
            content.push_str(&format!("line-{idx:05}: {unit_line}"));
            idx += 1;
        }
        std::fs::write(&log_path, content.as_bytes()).unwrap();
        assert!(content.len() as u64 > TAIL_READ_BYTES);

        let max_bytes = TAIL_READ_BYTES - 1;
        let (lines, modified) = tail_file_lines(&log_path, max_bytes, 10_000).await.unwrap();
        assert!(modified.is_some());
        assert!(!lines.is_empty());
        let total_bytes: usize = lines.iter().map(|l| l.len() + 1).sum();
        assert!(total_bytes as u64 <= max_bytes);
        for line in &lines {
            assert!(
                !line.contains('\u{FFFD}'),
                "corrupted UTF-8 replacement char in line: {line}"
            );
            assert!(
                line.starts_with("line-"),
                "partial leading line was not discarded: {line}"
            );
        }
        assert!(
            lines
                .last()
                .unwrap()
                .starts_with(&format!("line-{:05}:", idx - 1))
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn tail_file_lines_rejects_symlink_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.log");
        let link = dir.path().join("link.log");
        std::fs::write(&target, b"INFO target line\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(tail_file_lines(&link, TAIL_READ_BYTES, 50).await.is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tail_file_lines_truncates_overlong_multibyte_utf8_lines_safely() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("long-utf8.log");
        let long_line = format!("INFO {}\n", "界🔥".repeat(1200));
        assert!(long_line.len() > MAX_LOG_LINE_BYTES);
        std::fs::write(&log_path, long_line.as_bytes()).unwrap();

        let (lines, _) = tail_file_lines(&log_path, TAIL_READ_BYTES, 50)
            .await
            .unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("INFO 界🔥"));
        assert!(lines[0].ends_with(TRUNCATED_SUFFIX));
        assert!(lines[0].len() <= MAX_LOG_LINE_BYTES + TRUNCATED_SUFFIX.len());
        assert!(!lines[0].contains('\u{FFFD}'));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ingest_probe_logs_truncates_overlong_fields_safely() {
        let dir = tempfile::tempdir().unwrap();
        let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
            test_manifest(
                SlotKind::VaultRef,
                vec![Capability::ReadConfig, Capability::ReadSecretsRef],
            ),
            VaultConfig::default(),
        ));
        let ledger = DefaultLedger::new(
            test_manifest(
                SlotKind::Ledger,
                vec![
                    Capability::ReadConfig,
                    Capability::ReadLogs,
                    Capability::WriteLogs,
                ],
            ),
            LedgerConfig {
                accept_probe_logs: true,
                ..LedgerConfig::default()
            },
            dir.path().to_path_buf(),
            "hub-local".to_string(),
            vault,
        );

        let now = Utc::now();
        let overlong_node = "节".repeat(60);
        let overlong_service = "服".repeat(60);
        let overlong_message = "日🔥".repeat(1200);
        assert!(overlong_node.len() > MAX_PROBE_NODE_ID_BYTES);
        assert!(overlong_service.len() > MAX_PROBE_SERVICE_BYTES);
        assert!(overlong_message.len() > MAX_LOG_LINE_BYTES);

        let ingested = ledger
            .ingest_probe_logs(ProbeLogBatch {
                node_id: overlong_node,
                sent_at: now,
                records: vec![ProbeLogRecord {
                    ts: now,
                    service: overlong_service,
                    severity: Severity::Warn,
                    message: overlong_message,
                }],
            })
            .unwrap();
        assert_eq!(ingested, 1);

        let resp = ledger.query_logs(&LogQuery::default()).await.unwrap();
        assert_eq!(resp.entries.len(), 1);
        let entry = &resp.entries[0];
        let node_id = entry.node_id.as_deref().unwrap();
        let service = entry.service.as_deref().unwrap();
        assert!(!node_id.is_empty());
        assert!(node_id.len() <= MAX_PROBE_NODE_ID_BYTES);
        assert!(!service.is_empty());
        assert!(service.len() <= MAX_PROBE_SERVICE_BYTES);
        assert_eq!(entry.source, format!("probe:{node_id}"));
        assert!(entry.message.ends_with(TRUNCATED_SUFFIX));
        assert!(entry.message.len() <= MAX_LOG_LINE_BYTES + TRUNCATED_SUFFIX.len());
    }
}
