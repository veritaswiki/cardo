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

    pub async fn collect_snapshots_once(&self) -> (HubSnapshot, NetworkSnapshot) {
        let (hub, net) = self.collect_snapshots_arc().await;
        ((*hub).clone(), (*net).clone())
    }

    pub async fn collect_snapshots_arc(&self) -> (Arc<HubSnapshot>, Arc<NetworkSnapshot>) {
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

        let prev_update = self.update_status.load();
        let update_view = build_update_status_view(
            &rt.config.update,
            self.active_stream_count(),
            self.idle_for_secs(),
            self.is_config_tx_active(),
            prev_update.latest_version.clone(),
            prev_update.last_checked_at,
        );
        self.update_status.store(Arc::new(update_view.clone()));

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

        let net_arc = Arc::new(net_snap);
        let hub_arc = Arc::new(hub_snap);
        self.network_snapshot.store(Some(Arc::clone(&net_arc)));
        self.hub_snapshot.store(Some(Arc::clone(&hub_arc)));
        let _ = self.publish_yin_health_projection(&hub_arc, &net_arc);

        (hub_arc, net_arc)
    }

    pub fn spawn_periodic_collector(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let state = Arc::clone(self);
        let mut shutdown_rx = self.subscribe_shutdown();
        tokio::spawn(async move {
            if *shutdown_rx.borrow_and_update() {
                return;
            }
            loop {
                let interval_secs = state.runtime.load().config.mesh.sample_interval_secs.max(5);
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(Duration::from_secs(interval_secs)) => {}
                }
                if *shutdown_rx.borrow() {
                    break;
                }
                let _ = state.collect_snapshots_once().await;
            }
        })
    }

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

    pub async fn build_runtime_context_for_logs(
        &self,
        log_query: Option<LogQuery>,
    ) -> RuntimeContext {
        let rt = self.runtime.load();
        let hub_snapshot = self.hub_snapshot.load_full().map(|g| (*g).clone());
        let network_snapshot = self.network_snapshot.load_full().map(|g| (*g).clone());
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

#[cfg(test)]
mod tests {
    use super::*;
    use cardo_core::config::CardoConfig;

    #[tokio::test]
    async fn periodic_collector_exits_cleanly_on_shutdown() -> Result<()> {
        let unique = format!(
            "cardo-collector-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        );
        let data_dir = std::env::temp_dir().join(unique);
        tokio::fs::create_dir_all(&data_dir).await?;

        let mut cfg = CardoConfig::default();
        cfg.server.data_dir = data_dir.clone();
        cfg.mesh.sample_interval_secs = 60;
        let (state, _pulse_rx) = KernelState::initialize(cfg, None)?;

        let handle = state.spawn_periodic_collector();
        tokio::task::yield_now().await;
        state.trigger_shutdown();

        let finished = tokio::time::timeout(Duration::from_secs(1), handle).await;
        assert!(finished.is_ok());
        assert!(finished.is_ok_and(|res| res.is_ok()));

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
        Ok(())
    }

    #[tokio::test]
    async fn lock_free_snapshots_publish_share_arc_and_invalidate_atomically() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut cfg = CardoConfig::default();
        cfg.server.data_dir = dir.path().join("data");
        let (state, _pulse_rx) = KernelState::initialize(cfg, None)?;

        assert!(state.hub_snapshot.load_full().is_none());
        assert!(state.network_snapshot.load_full().is_none());

        let (hub, net) = state.collect_snapshots_arc().await;
        let loaded_hub = state.hub_snapshot.load_full().unwrap();
        let loaded_net = state.network_snapshot.load_full().unwrap();
        assert!(Arc::ptr_eq(&hub, &loaded_hub));
        assert!(Arc::ptr_eq(&net, &loaded_net));

        let mut readers = Vec::new();
        for _ in 0..8 {
            let st = Arc::clone(&state);
            readers.push(tokio::spawn(async move {
                for _ in 0..64 {
                    let _ = st.hub_snapshot.load_full();
                    let _ = st.network_snapshot.load_full();
                    let _ = st.update_status.load();
                    tokio::task::yield_now().await;
                }
            }));
        }
        state.invalidate_snapshots();
        assert!(state.hub_snapshot.load_full().is_none());
        assert!(state.network_snapshot.load_full().is_none());

        for r in readers {
            r.await?;
        }
        Ok(())
    }
}
