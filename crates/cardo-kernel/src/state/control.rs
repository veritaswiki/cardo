//! Redacted diagnostics export, atomic config hot-swap with auto-rollback,
//! secret resolution, and runtime alert evaluation.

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
use std::sync::Arc;
use tracing::info;

impl KernelState {
    /// Exports a fully redacted diagnostic bundle safe to share with any AI agent.
    pub async fn export_redacted_diagnostics(&self) -> Result<DiagnosticBundle> {
        self.export_redacted_diagnostics_for_workspace(None).await
    }

    /// Exports a strictly workspace-isolated, fully redacted diagnostic bundle.
    pub async fn export_redacted_diagnostics_for_workspace(
        &self,
        workspace_id: Option<&str>,
    ) -> Result<DiagnosticBundle> {
        let rt = self.runtime.load();
        let tenant_ws = workspace_id
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != DEFAULT_WORKSPACE_ID);

        if let Some(ws_id) = tenant_ws {
            let ws_owned = ws_id.to_string();
            let ws_for_hb = ws_owned.clone();
            let ws_for_pulses = ws_owned.clone();
            let tenant_hbs = self
                .with_store(move |s| s.list_heartbeats(Some(&ws_for_hb)))
                .await
                .unwrap_or_default();
            let recent_errors = self
                .query_merged_logs(&LogQuery {
                    only_errors: true,
                    limit: 100,
                    workspace_id: Some(ws_owned.clone()),
                    ..LogQuery::default()
                })
                .await
                .map(|r| r.entries)
                .unwrap_or_default();
            let recent_pulses = self
                .with_store(move |s| s.recent_pulses_for_workspace(100, Some(&ws_for_pulses)))
                .await
                .unwrap_or_default();

            let table = self.tenant_routes.load();
            let stale_secs = rt.config.mesh.probe_stale_after_secs;
            let (nodes, alerts, config_sha256, mut overall) =
                if let Some(tenant) = table.workspaces_by_id.get(ws_id) {
                    let net = tenant.build_network_snapshot(&tenant_hbs, stale_secs);
                    let update = self
                        .update_status
                        .read()
                        .ok()
                        .map(|u| u.clone())
                        .unwrap_or_default();
                    let hub = tenant.build_hub_snapshot(
                        self.active_stream_count(),
                        self.dropped_event_count(),
                        rt.modules.status_views(),
                        update,
                    );
                    (
                        net.nodes,
                        hub.alerts,
                        tenant.resources_sha256.clone(),
                        hub.overall,
                    )
                } else {
                    (Vec::new(), Vec::new(), String::new(), Severity::Ok)
                };

            for err in &recent_errors {
                overall = Severity::max_severity(overall, err.severity);
            }
            let bundle = DiagnosticBundle {
                generated_at: Utc::now(),
                cardo_version: cardo_core::CARDO_VERSION.to_string(),
                overall,
                active_streams: self.active_stream_count(),
                dropped_events: self.dropped_event_count(),
                config_sha256,
                alerts,
                nodes,
                modules: rt.modules.status_views(),
                recent_errors,
                recent_pulses,
            };
            let mut val = serde_json::to_value(&bundle)?;
            rt.modules.vault_ref().redact_json(&mut val);
            redact_json_value(&mut val);
            return serde_json::from_value(val)
                .context("failed re-decoding redacted diagnostic bundle");
        }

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

        // Mandatory defense-in-depth redaction across entire serialized bundle.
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

        // Re-hydrate persisted default-workspace probe heartbeats preserving original
        // received_at timestamps so dead edge nodes never resurrect as reachable after hot-reload or rollback.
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

    /// Atomically builds a new `RuntimeState`, re-verifies `allow_apply` and
    /// `expected_base_sha256` inside `config_tx_lock` (closing TOCTOU double-apply
    /// and concurrent drift races), runs a mandatory self-check on all 8 Bagua slots,
    /// writes ONE `0600` `snapshot-*.yaml` backup ONLY AFTER self-check passes,
    /// persists active config (if configured), swaps `ArcSwap<RuntimeState>`,
    /// finalizes plan status, and leaves zero phantom backups on failure.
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

        // Re-check policy & base hash under exclusive `config_tx_lock` to eliminate
        // concurrent double-apply and competing-plan drift races.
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

        // Build candidate modules & run 8-slot self-check BEFORE writing ANY backup or swapping.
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

        // Single-owner 0600 backup (`data_dir/backups/snapshot-*.yaml`) written ONLY after self-check passes.
        let backup_file = write_config_backup(
            &self.data_dir,
            &old_rt.config,
            &old_sha,
            new_cfg.control_mcp.max_backups,
        )?;
        let backup_path_str = backup_file.display().to_string();

        // Persist active config file if configured; clean up backup and abort before swap on error.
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

        // Atomic lock-free swap of Yang-plane runtime snapshot.
        let _swapped_old = self.runtime.swap(Arc::clone(&new_rt));
        self.replay_guard
            .set_window_secs(new_rt.config.identity.probe_replay_window_secs);
        self.invalidate_snapshots();
        let _ = self.refresh_tenant_routes().await;

        // Finalize plan as `applied` on the active runtime (persisted to `0600` control-plans.json).
        if let Some(pid) = plan_id {
            let _ = new_rt.modules.control_mcp().finalize_plan(pid, true);
        }

        // Record audit snapshot in SQLite and emit audit pulse.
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

    /// Single canonical rollback path used by BOTH `/api/control/rollback` and `/cardo/mcp` `cardo_rollback`.
    /// Enforces `control_mcp.allow_apply`, runs full 8-slot self-check, re-hydrates probe heartbeats,
    /// consumes the `snapshot-*.yaml` backup ONLY after self-check passes, updates `ReplayGuard`,
    /// records a SQLite audit snapshot, and emits an audit pulse.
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

        let prev_yaml = tokio::fs::read_to_string(&latest)
            .await
            .map_err(|_| RollbackError::Internal("failed reading backup snapshot".to_string()))?;
        let restored_cfg = CardoConfig::load_from_yaml_str(&prev_yaml)
            .map_err(|e| RollbackError::SelfCheckFailed(redact_text(&e.to_string())))?;

        // Run full 8-slot self-check + heartbeat re-hydration BEFORE consuming backup or swapping.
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

        // Consume snapshot (`snapshot-*.yaml` -> `.yaml.restored`) to prevent A <-> B ping-pong.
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
        let _ = self.refresh_tenant_routes().await;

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

/// Resolves a `SecretRef` strictly via `VaultRefSlot`.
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
