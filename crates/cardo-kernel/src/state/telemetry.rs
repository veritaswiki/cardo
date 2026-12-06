//! Background pulse consumer, periodic telemetry collector, merged log queries,
//! and module runtime context builders.

use super::control::evaluate_runtime_alerts;
use super::{KernelState, PulseEnvelope, RuntimeState};
use crate::store::{DEFAULT_WORKSPACE_ID, KernelStore, MetricPoint};
use crate::updater::build_update_status_view;
use anyhow::Result;
use arc_swap::ArcSwap;
use cardo_core::model::{
    HubSnapshot, LogEntry, LogQuery, LogsResponse, NetworkSnapshot, NodeSource, Severity,
    StreamEvent,
};
use cardo_core::module::RuntimeContext;
use cardo_core::redact::redact_text;
use chrono::Utc;
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::warn;

impl KernelState {
    /// Spawns the Yin-plane bounded pulse consumer task that micro-batches up to
    /// 256 queued pulses into a single `BEGIN IMMEDIATE ... COMMIT` SQLite
    /// transaction via `insert_pulses_batch_for_node_with_workspace` and flushes
    /// all remaining buffered pulses cleanly on shutdown.
    pub fn spawn_pulse_consumer(
        self: &Arc<Self>,
        mut pulse_rx: mpsc::Receiver<PulseEnvelope>,
    ) -> tokio::task::JoinHandle<()> {
        const PULSE_BATCH_MAX: usize = 256;
        const PULSE_STAGING_CAP: usize = 2048;

        let runtime = Arc::clone(&self.runtime);
        let store = Arc::clone(&self.store);
        let mut pulse_shutdown_rx = self.pulse_shutdown_tx.subscribe();

        tokio::spawn(async move {
            fn spawn_persist_batch(
                runtime: &Arc<ArcSwap<RuntimeState>>,
                store: &Arc<KernelStore>,
                mut batch: Vec<PulseEnvelope>,
            ) -> tokio::task::JoinHandle<()> {
                let (node_id, vault_for_extra) = {
                    let rt = runtime.load();
                    let extra_vault = if rt.config.vault.extra_redact_patterns.is_empty() {
                        None
                    } else {
                        Some(rt.modules.vault_ref())
                    };
                    (rt.config.mesh.node_id.clone(), extra_vault)
                };
                let store_bg = Arc::clone(store);
                tokio::task::spawn_blocking(move || {
                    if let Some(vault) = vault_for_extra {
                        for item in &mut batch {
                            item.event.redacted_summary =
                                vault.redact_text(&item.event.redacted_summary);
                        }
                    }
                    let mut used_tokens: Vec<String> = Vec::new();
                    let mut records: Vec<(StreamEvent, Option<String>)> =
                        Vec::with_capacity(batch.len());
                    for item in batch {
                        if let Some(tid) = item.used_token_id {
                            used_tokens.push(tid);
                        }
                        records.push((item.event, item.workspace_id));
                    }
                    if let Err(err) = store_bg
                        .insert_pulses_batch_for_node_with_workspace(&records, Some(&node_id))
                    {
                        warn!(
                            error = %redact_text(&err.to_string()),
                            "sqlite insert_pulses_batch failed"
                        );
                    }
                    if !used_tokens.is_empty()
                        && let Err(err) =
                            store_bg.touch_operator_tokens_last_used(&used_tokens, Utc::now())
                    {
                        warn!(
                            error = %redact_text(&err.to_string()),
                            "sqlite touch_operator_tokens_last_used failed"
                        );
                    }
                })
            }

            async fn await_persist(handle: tokio::task::JoinHandle<()>) {
                if let Err(err) = handle.await {
                    warn!(
                        error = %redact_text(&err.to_string()),
                        "sqlite pulse batch worker panicked"
                    );
                }
            }

            let mut pending: Vec<PulseEnvelope> = Vec::with_capacity(PULSE_BATCH_MAX);
            let mut in_flight: Option<tokio::task::JoinHandle<()>> = None;
            let mut channel_closed = false;

            if !*pulse_shutdown_rx.borrow_and_update() {
                loop {
                    // Dispatch next SQLite batch whenever the writer is idle and pulses are staged.
                    if in_flight.is_none() {
                        if !pending.is_empty() {
                            let take_n = pending.len().min(PULSE_BATCH_MAX);
                            let batch: Vec<PulseEnvelope> = pending.drain(..take_n).collect();
                            in_flight = Some(spawn_persist_batch(&runtime, &store, batch));
                        } else if pending.capacity() > PULSE_BATCH_MAX * 2 {
                            pending.shrink_to(PULSE_BATCH_MAX);
                        }
                    }

                    if channel_closed {
                        if let Some(handle) = in_flight.take() {
                            await_persist(handle).await;
                            continue;
                        }
                        break;
                    }

                    match in_flight.as_mut() {
                        Some(handle) if pending.len() < PULSE_STAGING_CAP => {
                            // Pipeline: keep draining `pulse_rx` into bounded `pending` while
                            // the blocking SQLite transaction commits, preventing Yang drops.
                            tokio::select! {
                                biased;
                                res = handle => {
                                    in_flight = None;
                                    if let Err(err) = res {
                                        warn!(
                                            error = %redact_text(&err.to_string()),
                                            "sqlite pulse batch worker panicked"
                                        );
                                    }
                                }
                                maybe_ev = pulse_rx.recv() => {
                                    match maybe_ev {
                                        Some(ev) => {
                                            pending.push(ev);
                                            while pending.len() < PULSE_STAGING_CAP {
                                                match pulse_rx.try_recv() {
                                                    Ok(next) => pending.push(next),
                                                    Err(_) => break,
                                                }
                                            }
                                        }
                                        None => channel_closed = true,
                                    }
                                }
                                changed = pulse_shutdown_rx.changed() => {
                                    if changed.is_err() || *pulse_shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                            }
                        }
                        Some(_) => {
                            // Staging buffer hit hard memory cap: wait for current batch to commit
                            // so bounded backpressure engages cleanly.
                            if let Some(handle) = in_flight.take() {
                                await_persist(handle).await;
                            }
                        }
                        None => {
                            tokio::select! {
                                biased;
                                maybe_ev = pulse_rx.recv() => {
                                    match maybe_ev {
                                        Some(ev) => {
                                            pending.push(ev);
                                            while pending.len() < PULSE_BATCH_MAX {
                                                match pulse_rx.try_recv() {
                                                    Ok(next) => pending.push(next),
                                                    Err(_) => break,
                                                }
                                            }
                                        }
                                        None => break,
                                    }
                                }
                                changed = pulse_shutdown_rx.changed() => {
                                    if changed.is_err() || *pulse_shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    if *pulse_shutdown_rx.borrow() {
                        break;
                    }
                }
            }

            if let Some(handle) = in_flight.take() {
                await_persist(handle).await;
            }

            // Always drain all remaining buffered pulses in batches into SQLite before exiting.
            loop {
                while pending.len() < PULSE_BATCH_MAX {
                    match pulse_rx.try_recv() {
                        Ok(ev) => pending.push(ev),
                        Err(_) => break,
                    }
                }
                if pending.is_empty() {
                    break;
                }
                let take_n = pending.len().min(PULSE_BATCH_MAX);
                let batch: Vec<PulseEnvelope> = pending.drain(..take_n).collect();
                await_persist(spawn_persist_batch(&runtime, &store, batch)).await;
            }
        })
    }

    /// Runs one Yin-plane telemetry/network/portal collection cycle and updates caches.
    pub async fn collect_snapshots_once(&self) -> (HubSnapshot, NetworkSnapshot) {
        let rt = self.runtime.load();

        let ingress_routes = match rt.modules.ingress().reconcile_status().await {
            Ok(routes) => {
                rt.modules.registry().ingress.record_success();
                if routes.is_empty() {
                    rt.modules.ingress().list_routes()
                } else {
                    routes
                }
            }
            Err(_) => {
                let _ = rt
                    .modules
                    .registry()
                    .ingress
                    .record_failure_and_maybe_trip();
                rt.modules.ingress().list_routes()
            }
        };

        let net_snap = match rt
            .modules
            .mesh()
            .network_snapshot(ingress_routes.clone())
            .await
        {
            Ok(snap) => {
                rt.modules.registry().mesh.record_success();
                snap
            }
            Err(err) => {
                let _ = rt.modules.registry().mesh.record_failure_and_maybe_trip();
                warn!(error = %redact_text(&err.to_string()), "mesh network_snapshot failed");
                NetworkSnapshot {
                    generated_at: Utc::now(),
                    tailscale_online: false,
                    tailscale_self_ip: None,
                    nodes: Vec::new(),
                    ingress_routes,
                    tailscale_exposures: Vec::new(),
                    workspace_id: None,
                }
            }
        };

        let modules = rt.modules.status_views();
        let alerts = evaluate_runtime_alerts(&rt.config, &net_snap);

        let update_view = build_update_status_view(
            &rt.config.update,
            self.active_stream_count(),
            self.idle_for_secs(),
            self.is_config_tx_active(),
            self.update_status
                .read()
                .ok()
                .and_then(|u| u.latest_version.clone()),
            self.update_status
                .read()
                .ok()
                .and_then(|u| u.last_checked_at),
        );
        if let Ok(mut u) = self.update_status.write() {
            *u = update_view.clone();
        }

        let mut hub_snap = match rt
            .modules
            .portal()
            .build_hub_snapshot(
                self.active_stream_count(),
                self.dropped_event_count(),
                alerts.clone(),
                modules.clone(),
                update_view.clone(),
                net_snap.tailscale_online,
            )
            .await
        {
            Ok(snap) => {
                rt.modules.registry().portal.record_success();
                snap
            }
            Err(err) => {
                let _ = rt.modules.registry().portal.record_failure_and_maybe_trip();
                warn!(error = %redact_text(&err.to_string()), "portal build_hub_snapshot failed");
                HubSnapshot {
                    version: cardo_core::CARDO_VERSION.to_string(),
                    generated_at: Utc::now(),
                    overall: Severity::Warn,
                    active_streams: self.active_stream_count(),
                    dropped_events: self.dropped_event_count(),
                    alerts: alerts.clone(),
                    groups: Vec::new(),
                    modules,
                    update: update_view,
                    workspace_id: None,
                }
            }
        };

        let hub_base = if hub_snap.overall == Severity::Unknown {
            Severity::Ok
        } else {
            hub_snap.overall
        };
        hub_snap.overall = hub_snap
            .alerts
            .iter()
            .fold(hub_base, |acc, a| Severity::max_severity(acc, a.severity));

        // Persist local node metric point to SQLite (7-day retention).
        if let Some(local) = net_snap
            .nodes
            .iter()
            .find(|n| n.source == NodeSource::Local)
            .or_else(|| net_snap.nodes.first())
        {
            let root_disk_pct = local
                .disks
                .iter()
                .find(|d| d.mount == "/")
                .or_else(|| local.disks.first())
                .map(|d| d.used_pct);
            let pt = MetricPoint {
                ts: net_snap.generated_at,
                node_id: local.id.clone(),
                cpu_user_pct: local.cpu_user_pct,
                cpu_steal_pct: local.cpu_steal_pct,
                mem_used_mib: local.mem_used_mib,
                mem_total_mib: local.mem_total_mib,
                root_disk_pct,
                active_streams: self.active_stream_count(),
                dropped_events: self.dropped_event_count(),
                rss_kib: local
                    .rss_kib
                    .or_else(cardo_core::telemetry::read_self_rss_kib),
            };
            let now = Utc::now();
            if let Err(err) = self
                .with_store(move |s| {
                    s.insert_metric_point(&pt)?;
                    let _ = s.prune_expired(now)?;
                    Ok(())
                })
                .await
            {
                warn!(error = %redact_text(&err.to_string()), "failed persisting metric point");
            }
        } else {
            let now = Utc::now();
            let _ = self.with_store(move |s| s.prune_expired(now)).await;
        }

        if let Ok(mut guard) = self.network_snapshot.write() {
            *guard = Some(net_snap.clone());
        }
        if let Ok(mut guard) = self.hub_snapshot.write() {
            *guard = Some(hub_snap.clone());
        }

        (hub_snap, net_snap)
    }

    pub fn spawn_periodic_collector(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let state = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let interval_secs = state.runtime.load().config.mesh.sample_interval_secs.max(5);
                tokio::time::sleep(Duration::from_secs(interval_secs)).await;
                let _ = state.collect_snapshots_once().await;
            }
        })
    }

    /// Queries merged, deduplicated redacted logs from canonical SQLite `KernelStore`
    /// and live `LedgerSlot` (tailed local files & journalctl).
    /// Non-default tenant workspaces are strictly isolated to SQLite rows tagged with
    /// their own `workspace_id` and NEVER see host `LedgerSlot` streams.
    pub async fn query_merged_logs(&self, query: &LogQuery) -> Result<LogsResponse> {
        let rt = self.runtime.load();
        let max_limit = rt.config.ledger.max_query_limit.max(1);
        let effective_limit = query.limit.clamp(1, max_limit);

        let is_non_default_tenant = query
            .workspace_id
            .as_deref()
            .map(str::trim)
            .is_some_and(|w| !w.is_empty() && w != DEFAULT_WORKSPACE_ID);

        let query_owned = query.clone();
        let store_res = self
            .with_store(move |s| s.query_logs(&query_owned, max_limit))
            .await?;

        if is_non_default_tenant {
            return Ok(store_res);
        }

        let slot_res = match rt.modules.ledger().query_logs(query).await {
            Ok(res) => {
                rt.modules.registry().ledger.record_success();
                Some(res)
            }
            Err(_) => {
                let _ = rt.modules.registry().ledger.record_failure_and_maybe_trip();
                None
            }
        };

        let mut available_sources: BTreeSet<String> =
            store_res.available_sources.into_iter().collect();
        let mut combined: Vec<LogEntry> = Vec::new();
        let mut seen: HashSet<cardo_core::model::LogDedupKey> = HashSet::new();

        for entry in store_res.entries {
            if seen.insert(entry.dedup_key()) {
                combined.push(entry);
            }
        }

        let mut slot_total_matched = 0usize;
        let mut slot_overlap = 0usize;
        if let Some(sr) = slot_res {
            slot_total_matched = sr.total_matched;
            for s in sr.available_sources {
                available_sources.insert(s);
            }
            for mut entry in sr.entries {
                entry.message = rt.modules.vault_ref().redact_text(&entry.message);
                entry.message = redact_text(&entry.message);
                if seen.insert(entry.dedup_key()) {
                    combined.push(entry);
                } else {
                    slot_overlap += 1;
                }
            }
        }

        combined.sort_by(|a, b| b.ts.cmp(&a.ts).then_with(|| b.id.cmp(&a.id)));
        let total_matched = store_res
            .total_matched
            .saturating_add(slot_total_matched.saturating_sub(slot_overlap))
            .max(combined.len());
        let truncated = total_matched > effective_limit || store_res.truncated;
        combined.truncate(effective_limit);

        Ok(LogsResponse {
            generated_at: Utc::now(),
            total_matched,
            truncated,
            available_sources: available_sources.into_iter().collect(),
            entries: combined,
        })
    }

    /// Builds a `RuntimeContext` snapshot for `ControlMcpSlot` and `LedgerSlot::export_diagnostics`.
    pub async fn build_runtime_context(&self) -> RuntimeContext {
        self.build_runtime_context_for_logs(Some(LogQuery {
            limit: 100,
            ..LogQuery::default()
        }))
        .await
    }

    /// Builds a `RuntimeContext` with an optional custom `LogQuery` (allowing `cardo_logs_query`
    /// to query the full merged SQLite + Ledger store instead of a truncated 100-row slice).
    pub async fn build_runtime_context_for_logs(
        &self,
        log_query: Option<LogQuery>,
    ) -> RuntimeContext {
        let rt = self.runtime.load();
        let hub_snapshot = self.hub_snapshot.read().ok().and_then(|g| g.clone());
        let network_snapshot = self.network_snapshot.read().ok().and_then(|g| g.clone());
        let recent_plans = rt.modules.control_mcp().recent_plans();
        let can_rollback = self.can_rollback();
        let ai_connect_snapshot = Some(
            rt.modules
                .ai_pipe()
                .ai_connect_snapshot(recent_plans, can_rollback),
        );
        let recent_logs = match log_query {
            Some(q) => self
                .query_merged_logs(&q)
                .await
                .map(|r| r.entries)
                .unwrap_or_default(),
            None => Vec::new(),
        };
        let recent_pulses = self
            .with_store(|s| s.recent_pulses_for_workspace(100, Some(DEFAULT_WORKSPACE_ID)))
            .await
            .unwrap_or_default();
        let modules = rt.modules.status_views();

        RuntimeContext {
            config: rt.config.clone(),
            active_streams: self.active_stream_count(),
            dropped_events: self.dropped_event_count(),
            hub_snapshot,
            network_snapshot,
            ai_connect_snapshot,
            recent_logs,
            recent_pulses,
            modules,
        }
    }
}
