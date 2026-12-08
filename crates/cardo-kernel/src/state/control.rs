use super::{ConfigTxGuard, KernelState, RollbackError, RuntimeState};
use crate::store::DEFAULT_WORKSPACE_ID;
use anyhow::{Context, Result, bail};
use cardo_core::config::{
    CardoConfig, SecretRef, consume_config_backup, list_config_backups, write_config_backup,
};
use cardo_core::crypto::write_file_0600;
use cardo_core::model::{
    AlertBannerItem, DiagnosticBundle, ErrorClass, LogQuery, NetworkSnapshot, Severity,
    StreamEvent, StreamKind,
};
use cardo_core::module::{RollbackReceipt, SlotHealth};
use cardo_core::redact::{redact_json_value, redact_text};
use chrono::Utc;
use std::path::Path;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tracing::info;

const MAX_BACKUP_YAML_BYTES: u64 = 2 * 1024 * 1024;

async fn read_backup_yaml_bounded(path: &Path) -> Result<String> {
    let link_meta = tokio::fs::symlink_metadata(path)
        .await
        .context("failed inspecting backup snapshot metadata")?;
    if !link_meta.file_type().is_file() {
        bail!("backup snapshot must be a regular file");
    }

    let file = tokio::fs::File::open(path)
        .await
        .context("failed opening backup snapshot")?;
    let opened_meta = file
        .metadata()
        .await
        .context("failed reading opened backup snapshot metadata")?;
    if !opened_meta.file_type().is_file() {
        bail!("opened backup snapshot must be a regular file");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if link_meta.dev() != opened_meta.dev() || link_meta.ino() != opened_meta.ino() {
            bail!("backup snapshot changed concurrently during open");
        }
    }

    let mut bytes = Vec::new();
    let mut limited = AsyncReadExt::take(file, MAX_BACKUP_YAML_BYTES + 1);
    limited
        .read_to_end(&mut bytes)
        .await
        .context("failed reading backup snapshot")?;
    if bytes.len() as u64 > MAX_BACKUP_YAML_BYTES {
        bail!("backup snapshot exceeds size limit");
    }

    String::from_utf8(bytes).context("backup snapshot is not valid utf-8")
}

impl KernelState {
    pub async fn export_redacted_diagnostics(&self) -> Result<DiagnosticBundle> {
        let rt = self.runtime.load();
        let ctx = self
            .build_runtime_context_for_logs(Some(LogQuery {
                only_errors: true,
                limit: 100,
                workspace_id: Some(DEFAULT_WORKSPACE_ID.to_string()),
                ..LogQuery::default()
            }))
            .await;
        let mut bundle = match rt.modules.ledger().export_diagnostics(&ctx).await {
            Ok(b) => {
                rt.modules.registry().ledger.record_success();
                b
            }
            Err(err) => {
                let _ = rt.modules.registry().ledger.record_failure_and_maybe_trip();
                return Err(err);
            }
        };

        if bundle.nodes.is_empty()
            && let Some(ref net) = ctx.network_snapshot
        {
            bundle.nodes = net.nodes.clone();
        }
        if bundle.alerts.is_empty()
            && let Some(ref hub) = ctx.hub_snapshot
        {
            bundle.alerts = hub.alerts.clone();
        }
        let bundle_base = if bundle.overall == Severity::Unknown {
            Severity::Ok
        } else {
            bundle.overall
        };
        bundle.overall = bundle.alerts.iter().fold(bundle_base, |acc, a| {
            Severity::max_severity(acc, a.severity)
        });

        let mut val = serde_json::to_value(&bundle)?;
        rt.modules.vault_ref().redact_json(&mut val);
        redact_json_value(&mut val);
        serde_json::from_value(val).context("failed re-decoding redacted diagnostic bundle")
    }

    pub fn can_rollback(&self) -> bool {
        let rt = self.runtime.load();
        rt.config.control_mcp.allow_apply && !list_config_backups(&self.data_dir).is_empty()
    }

    async fn build_and_verify_runtime(&self, cfg: &CardoConfig) -> Result<Arc<RuntimeState>> {
        cfg.validate()
            .context("configuration failed validation before hot-reload")?;

        let new_modules = (self.module_builder)(cfg, self.data_dir.clone())
            .context("failed constructing modules for candidate configuration")?;

        let views = new_modules.status_views();
        if views.len() != 8 {
            bail!(
                "hot-reload self-check failed: expected 8 Bagua slots, got {}",
                views.len()
            );
        }
        for v in &views {
            if let SlotHealth::Unhealthy { ref reason } = v.health {
                bail!(
                    "hot-reload self-check failed: slot {:?} unhealthy ({})",
                    v.slot,
                    redact_text(reason)
                );
            }
        }

        let persisted_hbs = self
            .with_store(|s| s.list_heartbeats(Some(DEFAULT_WORKSPACE_ID)))
            .await
            .unwrap_or_default();
        for (hb, received_at) in persisted_hbs.into_values() {
            let _ = new_modules
                .mesh()
                .ingest_probe_heartbeat_at(hb, received_at);
        }

        Ok(Arc::new(RuntimeState::new(cfg.clone(), new_modules)?))
    }

    fn invalidate_snapshots(&self) {
        if let Ok(mut g) = self.network_snapshot.write() {
            *g = None;
        }
        if let Ok(mut g) = self.hub_snapshot.write() {
            *g = None;
        }
    }

    pub async fn apply_new_config(
        &self,
        new_cfg: CardoConfig,
        action: &str,
        plan_id: Option<&str>,
        expected_base_sha256: Option<&str>,
        summary: &str,
    ) -> Result<(String, String, Option<String>)> {
        let _tx_lock = self.config_tx_lock.lock().await;
        let _tx_flag = ConfigTxGuard::acquire(Arc::clone(&self.config_tx_active));

        let old_rt = self.runtime.load_full();
        let old_sha = old_rt.config_sha256.clone();

        if plan_id.is_some() || expected_base_sha256.is_some() {
            if !old_rt.config.control_mcp.allow_apply {
                bail!("apply_plan is disabled by control_mcp.allow_apply=false");
            }
            if let Some(expected) = expected_base_sha256
                && old_sha != expected
            {
                bail!(
                    "configuration drifted before commit (expected base_sha256={expected}, current={old_sha})"
                );
            }
            if let Some(pid) = plan_id {
                let not_pending = old_rt
                    .modules
                    .control_mcp()
                    .recent_plans()
                    .into_iter()
                    .find(|p| p.plan_id == pid)
                    .is_some_and(|p| p.status != "pending");
                if not_pending {
                    bail!("plan '{pid}' is no longer pending");
                }
            }
        }

        let new_rt = match self.build_and_verify_runtime(&new_cfg).await {
            Ok(rt) => rt,
            Err(err) => {
                if let Some(pid) = plan_id {
                    let _ = old_rt.modules.control_mcp().finalize_plan(pid, false);
                }
                return Err(err);
            }
        };
        let new_sha = new_rt.config_sha256.clone();

        let backup_file = write_config_backup(
            &self.data_dir,
            &old_rt.config,
            &old_sha,
            new_cfg.control_mcp.max_backups,
        )?;
        let backup_path_str = backup_file.display().to_string();

        let new_yaml = new_cfg.to_yaml_string()?;
        if let Some(ref cfg_path) = self.config_path
            && let Err(err) = write_file_0600(cfg_path, new_yaml.as_bytes())
        {
            let _ = tokio::fs::remove_file(&backup_file).await;
            if let Some(pid) = plan_id {
                let _ = old_rt.modules.control_mcp().finalize_plan(pid, false);
            }
            return Err(err).with_context(|| {
                format!(
                    "failed persisting active config to {}; keeping previous runtime",
                    cfg_path.display()
                )
            });
        }

        let _swapped_old = self.runtime.swap(Arc::clone(&new_rt));
        self.replay_guard
            .set_window_secs(new_rt.config.identity.probe_replay_window_secs);
        self.invalidate_snapshots();

        if let Some(pid) = plan_id {
            let _ = new_rt.modules.control_mcp().finalize_plan(pid, true);
        }

        let sha_for_db = new_sha.clone();
        let action_owned = action.to_string();
        let plan_id_owned = plan_id.map(String::from);
        let summary_owned = summary.to_string();
        let yaml_for_db = new_yaml.clone();
        let _ = self
            .with_store(move |s| {
                s.record_config_snapshot(
                    &sha_for_db,
                    &action_owned,
                    plan_id_owned.as_deref(),
                    &summary_owned,
                    &yaml_for_db,
                )
            })
            .await;

        self.emit_pulse(StreamEvent {
            ts: Utc::now(),
            req_id: uuid::Uuid::new_v4().simple().to_string(),
            source: "kernel".to_string(),
            endpoint_id: Some("config_hot_reload".to_string()),
            kind: StreamKind::AuditEvent,
            severity: Severity::Ok,
            status: Some(200),
            err_class: ErrorClass::None,
            ttft_ms: None,
            total_ms: None,
            bytes: Some(new_yaml.len() as u64),
            redacted_summary: format!(
                "config {action}: {} -> {}",
                crate::http_util::safe_utf8_prefix(&old_sha, 12),
                crate::http_util::safe_utf8_prefix(&new_sha, 12)
            ),
        });

        info!(
            action = action,
            old_sha = %old_sha,
            new_sha = %new_sha,
            "atomically swapped Cardo RuntimeState"
        );

        Ok((old_sha, new_sha, Some(backup_path_str)))
    }

    pub async fn rollback_config(
        &self,
        via: &str,
    ) -> std::result::Result<RollbackReceipt, RollbackError> {
        let _tx_lock = self.config_tx_lock.lock().await;
        let _tx_flag = ConfigTxGuard::acquire(Arc::clone(&self.config_tx_active));

        let current_rt = self.runtime.load_full();
        if !current_rt.config.control_mcp.allow_apply {
            return Err(RollbackError::PolicyBlocked(
                "rollback is disabled by control_mcp.allow_apply=false".to_string(),
            ));
        }

        let backups = list_config_backups(&self.data_dir);
        let Some(latest) = backups.last().cloned() else {
            return Err(RollbackError::Unavailable(
                "no configuration backup snapshot available for rollback".to_string(),
            ));
        };

        let restored_from = latest
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("snapshot.yaml")
            .to_string();

        let prev_yaml = read_backup_yaml_bounded(&latest)
            .await
            .map_err(|_| RollbackError::Internal("failed reading backup snapshot".to_string()))?;
        let restored_cfg = CardoConfig::load_from_yaml_str(&prev_yaml)
            .map_err(|e| RollbackError::SelfCheckFailed(redact_text(&e.to_string())))?;

        let new_rt = self
            .build_and_verify_runtime(&restored_cfg)
            .await
            .map_err(|e| RollbackError::SelfCheckFailed(redact_text(&e.to_string())))?;
        let restored_sha = new_rt.config_sha256.clone();
        let old_sha = current_rt.config_sha256.clone();

        if let Some(ref cfg_path) = self.config_path {
            write_file_0600(cfg_path, prev_yaml.as_bytes()).map_err(|e| {
                RollbackError::Internal(format!(
                    "failed persisting rolled-back config: {}",
                    redact_text(&e.to_string())
                ))
            })?;
        }

        consume_config_backup(&latest).map_err(|e| {
            RollbackError::Internal(format!(
                "failed archiving consumed backup: {}",
                redact_text(&e.to_string())
            ))
        })?;

        self.runtime.store(Arc::clone(&new_rt));
        self.replay_guard
            .set_window_secs(new_rt.config.identity.probe_replay_window_secs);
        self.invalidate_snapshots();

        let sha_for_db = restored_sha.clone();
        let summary_db = format!("rolled back from {restored_from} via {via}");
        let yaml_for_db = prev_yaml.clone();
        let _ = self
            .with_store(move |s| {
                s.record_config_snapshot(&sha_for_db, "rollback", None, &summary_db, &yaml_for_db)
            })
            .await;

        self.emit_pulse(StreamEvent {
            ts: Utc::now(),
            req_id: uuid::Uuid::new_v4().simple().to_string(),
            source: "kernel".to_string(),
            endpoint_id: Some("config_rollback".to_string()),
            kind: StreamKind::AuditEvent,
            severity: Severity::Warn,
            status: Some(200),
            err_class: ErrorClass::None,
            ttft_ms: None,
            total_ms: None,
            bytes: Some(prev_yaml.len() as u64),
            redacted_summary: format!(
                "config rollback ({via}): {} -> {} from {restored_from}",
                crate::http_util::safe_utf8_prefix(&old_sha, 12),
                crate::http_util::safe_utf8_prefix(&restored_sha, 12)
            ),
        });

        info!(
            via = via,
            restored_from = %restored_from,
            restored_sha = %restored_sha,
            "atomically rolled back Cardo RuntimeState"
        );

        Ok(RollbackReceipt {
            rolled_back_at: Utc::now(),
            restored_from,
            restored_sha256: restored_sha,
        })
    }
}

pub fn resolve_secret_value(rt: &RuntimeState, secret_ref: &SecretRef) -> Result<String> {
    match rt.modules.vault_ref().resolve_secret(secret_ref) {
        Ok(val) if !val.trim().is_empty() => Ok(val),
        Ok(_) => bail!("resolved secret is empty"),
        Err(_) => bail!("credential unavailable from vault_ref"),
    }
}

pub(super) fn evaluate_runtime_alerts(
    cfg: &CardoConfig,
    net: &NetworkSnapshot,
) -> Vec<AlertBannerItem> {
    let mut alerts = Vec::new();
    let now = Utc::now();

    for node in &net.nodes {
        if !node.reachable {
            alerts.push(AlertBannerItem {
                id: format!("node-unreachable:{}", node.id),
                severity: Severity::Critical,
                source: format!("node:{}", node.id),
                title: format!("Node {} unreachable", node.display_name),
                detail: node
                    .error
                    .clone()
                    .unwrap_or_else(|| "probe heartbeat timed out".to_string()),
                ts: now,
            });
        }
        if let Some(steal) = node.cpu_steal_pct
            && steal >= cfg.mesh.steal_warn_pct
        {
            alerts.push(AlertBannerItem {
                id: format!("node-steal:{}", node.id),
                severity: Severity::Warn,
                source: format!("node:{}", node.id),
                title: format!("High CPU steal on {}", node.display_name),
                detail: format!("steal={steal:.1}% >= {:.1}%", cfg.mesh.steal_warn_pct),
                ts: now,
            });
        }
        for disk in &node.disks {
            if disk.used_pct >= cfg.mesh.disk_critical_pct {
                alerts.push(AlertBannerItem {
                    id: format!("disk-crit:{}:{}", node.id, disk.mount),
                    severity: Severity::Critical,
                    source: format!("node:{}", node.id),
                    title: format!("Disk critical on {} ({})", node.display_name, disk.mount),
                    detail: format!("used {}% ({:.1} GiB avail)", disk.used_pct, disk.avail_gib),
                    ts: now,
                });
            } else if disk.used_pct >= cfg.mesh.disk_warn_pct {
                alerts.push(AlertBannerItem {
                    id: format!("disk-warn:{}:{}", node.id, disk.mount),
                    severity: Severity::Warn,
                    source: format!("node:{}", node.id),
                    title: format!("Disk warning on {} ({})", node.display_name, disk.mount),
                    detail: format!("used {}% ({:.1} GiB avail)", disk.used_pct, disk.avail_gib),
                    ts: now,
                });
            }
        }
    }

    alerts
}

#[cfg(test)]
mod tests {
    use super::{MAX_BACKUP_YAML_BYTES, read_backup_yaml_bounded};
    use anyhow::Result;

    #[tokio::test]
    async fn read_backup_yaml_bounded_reads_regular_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("snapshot.yaml");
        let expected = "version: 1\nname: cardo\n";
        tokio::fs::write(&path, expected).await?;

        let actual = read_backup_yaml_bounded(&path).await?;
        assert_eq!(actual, expected);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_backup_yaml_bounded_rejects_symlink() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("target.yaml");
        let link = dir.path().join("snapshot-link.yaml");
        tokio::fs::write(&target, "version: 1\n").await?;
        tokio::fs::symlink(&target, &link).await?;

        let err = read_backup_yaml_bounded(&link).await;
        assert!(err.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn read_backup_yaml_bounded_rejects_oversized_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("oversized.yaml");
        let len = usize::try_from(MAX_BACKUP_YAML_BYTES + 1)?;
        let payload = vec![b'a'; len];
        tokio::fs::write(&path, &payload).await?;

        let err = read_backup_yaml_bounded(&path).await;
        assert!(err.is_err());
        Ok(())
    }
}
