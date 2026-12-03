//! Dual-plane kernel runtime state (`ArcSwap<RuntimeState>` Yang snapshot +
//! Yin-plane SQLite store, bounded non-blocking pulse channel, collector, and
//! atomic self-checked config hot-swap with auto-rollback).

use crate::store::{KernelStore, MetricPoint};
use crate::updater::build_update_status_view;
use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use cardo_core::config::{CardoConfig, SecretFileExtractor, SecretRef, SecretRefKind};
use cardo_core::crypto::{ReplayGuard, ensure_dir_0700, verify_mode_0600, write_file_0600};
use cardo_core::model::{
    AlertBannerItem, DiagnosticBundle, ErrorClass, HealthStatus, HubSnapshot, IngressRouteView,
    LogEntry, LogQuery, LogsResponse, NetworkSnapshot, NodeSource, NodeStatus, ProbeHeartbeat,
    Severity, StreamEvent, StreamKind, UpdateStatusView,
};
use cardo_core::module::{RuntimeContext, SlotHealth};
use cardo_core::redact::{redact_json_value, redact_text};
use cardo_modules::{CardoModules, build_default_modules};
use chrono::{DateTime, Utc};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex as TokioMutex, mpsc};
use tracing::{info, warn};

const MAX_RECENT_PULSES: usize = 256;

pub type ModuleBuilder = Arc<dyn Fn(&CardoConfig, PathBuf) -> Result<CardoModules> + Send + Sync>;

/// Immutable Yang-plane snapshot swapped atomically via `ArcSwap`.
pub struct RuntimeState {
    pub config: CardoConfig,
    pub modules: CardoModules,
    pub loaded_at: DateTime<Utc>,
    pub config_sha256: String,
}

impl RuntimeState {
    pub fn new(config: CardoConfig, modules: CardoModules) -> Result<Self> {
        let config_sha256 = config.canonical_sha256()?;
        Ok(Self {
            config,
            modules,
            loaded_at: Utc::now(),
            config_sha256,
        })
    }
}

/// RAII guard tracking an active Yang-plane request or SSE stream.
/// Decrements `active_streams` and updates `last_activity_epoch` on drop.
pub struct ActiveStreamGuard {
    active_streams: Arc<AtomicUsize>,
    last_activity_epoch: Arc<AtomicU64>,
}

impl ActiveStreamGuard {
    pub fn acquire(active_streams: Arc<AtomicUsize>, last_activity_epoch: Arc<AtomicU64>) -> Self {
        active_streams.fetch_add(1, Ordering::AcqRel);
        last_activity_epoch.store(now_epoch_secs(), Ordering::Release);
        Self {
            active_streams,
            last_activity_epoch,
        }
    }
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.last_activity_epoch
            .store(now_epoch_secs(), Ordering::Release);
        self.active_streams.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ConfigTxGuard {
    flag: Arc<AtomicBool>,
}

impl ConfigTxGuard {
    fn acquire(flag: Arc<AtomicBool>) -> Self {
        flag.store(true, Ordering::Release);
        Self { flag }
    }
}

impl Drop for ConfigTxGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct KernelState {
    pub runtime: Arc<ArcSwap<RuntimeState>>,
    pub previous_runtime: RwLock<Option<Arc<RuntimeState>>>,
    pub active_streams: Arc<AtomicUsize>,
    pub last_activity_epoch: Arc<AtomicU64>,
    pub dropped_events: Arc<AtomicU64>,
    pub config_tx_active: Arc<AtomicBool>,
    pub config_tx_lock: TokioMutex<()>,
    pub config_path: Option<PathBuf>,
    pub data_dir: PathBuf,
    pub store: Arc<KernelStore>,
    pub replay_guard: Arc<ReplayGuard>,
    pub pulse_tx: mpsc::Sender<StreamEvent>,
    pub recent_pulses: Arc<RwLock<VecDeque<StreamEvent>>>,
    pub heartbeats: Arc<RwLock<HashMap<String, ProbeHeartbeat>>>,
    pub hub_snapshot: Arc<RwLock<Option<HubSnapshot>>>,
    pub network_snapshot: Arc<RwLock<Option<NetworkSnapshot>>>,
    pub update_status: Arc<RwLock<UpdateStatusView>>,
    pub loopback_client: reqwest::Client,
    pub keepalive_client: reqwest::Client,
    module_builder: ModuleBuilder,
}

impl KernelState {
    pub fn initialize(
        config: CardoConfig,
        config_path: Option<PathBuf>,
    ) -> Result<(Arc<Self>, mpsc::Receiver<StreamEvent>)> {
        let builder: ModuleBuilder = Arc::new(build_default_modules);
        Self::initialize_with_builder(config, config_path, builder)
    }

    pub fn initialize_with_builder(
        config: CardoConfig,
        config_path: Option<PathBuf>,
        module_builder: ModuleBuilder,
    ) -> Result<(Arc<Self>, mpsc::Receiver<StreamEvent>)> {
        config.validate()?;
        let data_dir = config.server.data_dir.clone();
        ensure_dir_0700(&data_dir)?;

        let store = Arc::new(KernelStore::open(
            &data_dir,
            config.ledger.sqlite_path.as_deref(),
            config.ledger.retention_days,
        )?);

        let initial_hbs = store.load_heartbeats().unwrap_or_default();
        let modules = (module_builder)(&config, data_dir.clone())?;
        for hb in initial_hbs.values() {
            let _ = modules.mesh().ingest_probe_heartbeat(hb.clone());
        }

        let initial_rt = Arc::new(RuntimeState::new(config.clone(), modules)?);
        if let Ok(yaml) = config.to_yaml_string() {
            let _ = store.record_config_snapshot(
                &initial_rt.config_sha256,
                "startup",
                None,
                "initial kernel startup configuration",
                &yaml,
            );
        }

        let pulse_cap = config.server.pulse_channel_capacity.max(1);
        let (pulse_tx, pulse_rx) = mpsc::channel::<StreamEvent>(pulse_cap);

        let initial_pulses: VecDeque<StreamEvent> = store
            .recent_pulses(MAX_RECENT_PULSES)
            .unwrap_or_default()
            .into_iter()
            .collect();

        // Dedicated non-keepalive loopback client eliminates ECONNRESET 502 races
        // against local MCP/model upstreams with short idle timeouts.
        let loopback_client = reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .build()
            .context("failed building non-keepalive proxy HTTP client")?;

        let keepalive_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .build()
            .context("failed building keepalive proxy HTTP client")?;

        let now_epoch = now_epoch_secs();
        let initial_update = build_update_status_view(&config.update, 0, 0, false, None, None);

        let state = Arc::new(Self {
            runtime: Arc::new(ArcSwap::from(initial_rt)),
            previous_runtime: RwLock::new(None),
            active_streams: Arc::new(AtomicUsize::new(0)),
            last_activity_epoch: Arc::new(AtomicU64::new(now_epoch)),
            dropped_events: Arc::new(AtomicU64::new(0)),
            config_tx_active: Arc::new(AtomicBool::new(false)),
            config_tx_lock: TokioMutex::new(()),
            config_path,
            data_dir,
            store,
            replay_guard: Arc::new(ReplayGuard::new(config.identity.probe_replay_window_secs)),
            pulse_tx,
            recent_pulses: Arc::new(RwLock::new(initial_pulses)),
            heartbeats: Arc::new(RwLock::new(initial_hbs)),
            hub_snapshot: Arc::new(RwLock::new(None)),
            network_snapshot: Arc::new(RwLock::new(None)),
            update_status: Arc::new(RwLock::new(initial_update)),
            loopback_client,
            keepalive_client,
            module_builder,
        });

        Ok((state, pulse_rx))
    }

    pub fn acquire_stream_guard(&self) -> ActiveStreamGuard {
        ActiveStreamGuard::acquire(
            Arc::clone(&self.active_streams),
            Arc::clone(&self.last_activity_epoch),
        )
    }

    pub fn active_stream_count(&self) -> usize {
        self.active_streams.load(Ordering::Acquire)
    }

    pub fn dropped_event_count(&self) -> u64 {
        self.dropped_events.load(Ordering::Acquire)
    }

    pub fn idle_for_secs(&self) -> u64 {
        if self.active_stream_count() > 0 {
            return 0;
        }
        let last = self.last_activity_epoch.load(Ordering::Acquire);
        now_epoch_secs().saturating_sub(last)
    }

    pub fn is_config_tx_active(&self) -> bool {
        self.config_tx_active.load(Ordering::Acquire)
    }

    /// Non-blocking Yang -> Yin pulse emission. On full bounded channel, increments
    /// `dropped_events` and NEVER blocks the Yang data plane.
    pub fn emit_pulse(&self, mut event: StreamEvent) {
        event.redacted_summary = redact_text(&event.redacted_summary);
        if self.pulse_tx.try_send(event).is_err() {
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Spawns the Yin-plane bounded pulse consumer task that persists pulses to
    /// `LedgerSlot` and SQLite without ever blocking Yang requests.
    pub fn spawn_pulse_consumer(
        self: &Arc<Self>,
        mut pulse_rx: mpsc::Receiver<StreamEvent>,
    ) -> tokio::task::JoinHandle<()> {
        let state = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(mut ev) = pulse_rx.recv().await {
                let rt = state.runtime.load();
                ev.redacted_summary = rt.modules.vault_ref().redact_text(&ev.redacted_summary);

                if let Err(err) = rt.modules.ledger().record_pulse(ev.clone()) {
                    warn!(error = %redact_text(&err.to_string()), "ledger record_pulse failed");
                }
                if let Err(err) = state.store.insert_stream_event(&ev) {
                    warn!(error = %redact_text(&err.to_string()), "sqlite insert_stream_event failed");
                }
                if let Ok(mut buf) = state.recent_pulses.write() {
                    buf.push_front(ev);
                    while buf.len() > MAX_RECENT_PULSES {
                        buf.pop_back();
                    }
                }
            }
        })
    }

    /// Runs one Yin-plane telemetry/network/portal collection cycle and updates caches.
    pub async fn collect_snapshots_once(&self) -> (HubSnapshot, NetworkSnapshot) {
        let rt = self.runtime.load();

        let ingress_routes = match rt.modules.ingress().reconcile_status().await {
            Ok(routes) if !routes.is_empty() => routes,
            _ => {
                let listed = rt.modules.ingress().list_routes();
                if !listed.is_empty() {
                    listed
                } else {
                    synthesize_ingress_routes(&rt.config)
                }
            }
        };

        let mut net_snap = match rt
            .modules
            .mesh()
            .network_snapshot(ingress_routes.clone())
            .await
        {
            Ok(snap) => snap,
            Err(err) => {
                warn!(error = %redact_text(&err.to_string()), "mesh network_snapshot failed");
                NetworkSnapshot {
                    generated_at: Utc::now(),
                    tailscale_online: false,
                    tailscale_self_ip: None,
                    nodes: Vec::new(),
                    ingress_routes,
                    tailscale_exposures: Vec::new(),
                }
            }
        };

        // Ensure persisted probe heartbeats appear in NetworkSnapshot even before Wave 3 MeshSlot replaces stubs.
        merge_persisted_heartbeats(&rt.config, &self.heartbeats, &mut net_snap);

        let modules = rt.modules.status_views();
        let alerts = evaluate_runtime_alerts(&rt.config, &net_snap, &modules);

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
            Ok(snap) => snap,
            Err(err) => {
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
                }
            }
        };

        hub_snap.overall = rollup_severity(&hub_snap.alerts, hub_snap.overall);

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
            if let Err(err) = self.store.insert_metric_point(&pt) {
                warn!(error = %redact_text(&err.to_string()), "failed persisting metric point");
            }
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

    /// Queries merged, deduplicated redacted logs from both `LedgerSlot` and SQLite store.
    pub async fn query_merged_logs(&self, query: &LogQuery) -> Result<LogsResponse> {
        let rt = self.runtime.load();
        let max_limit = rt.config.ledger.max_query_limit.max(1);
        let effective_limit = query.limit.clamp(1, max_limit);

        let slot_res = rt.modules.ledger().query_logs(query).await.ok();
        let store_res = self.store.query_logs(query, max_limit)?;

        let mut available_sources: BTreeSet<String> =
            store_res.available_sources.into_iter().collect();
        let mut combined: Vec<LogEntry> = Vec::new();
        let mut seen: HashSet<(i64, String, String)> = HashSet::new();

        if let Some(sr) = slot_res {
            for s in sr.available_sources {
                available_sources.insert(s);
            }
            for mut entry in sr.entries {
                entry.message = redact_text(&entry.message);
                let key = (
                    entry.ts.timestamp_millis(),
                    entry.source.clone(),
                    entry.message.clone(),
                );
                if seen.insert(key) {
                    combined.push(entry);
                }
            }
        }

        for entry in store_res.entries {
            let key = (
                entry.ts.timestamp_millis(),
                entry.source.clone(),
                entry.message.clone(),
            );
            if seen.insert(key) {
                combined.push(entry);
            }
        }

        combined.sort_by(|a, b| b.ts.cmp(&a.ts).then_with(|| b.id.cmp(&a.id)));
        let total_matched = combined.len().max(store_res.total_matched);
        let truncated = combined.len() > effective_limit || store_res.truncated;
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
        let recent_logs = self
            .query_merged_logs(&LogQuery {
                limit: 100,
                ..LogQuery::default()
            })
            .await
            .map(|r| r.entries)
            .unwrap_or_default();
        let recent_pulses = self
            .recent_pulses
            .read()
            .ok()
            .map(|buf| buf.iter().take(100).cloned().collect())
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

    /// Exports a fully redacted diagnostic bundle safe to share with any AI agent.
    pub async fn export_redacted_diagnostics(&self) -> Result<DiagnosticBundle> {
        let rt = self.runtime.load();
        let ctx = self.build_runtime_context().await;
        let mut bundle = rt.modules.ledger().export_diagnostics(&ctx).await?;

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
        if bundle.recent_errors.is_empty() {
            bundle.recent_errors = self
                .query_merged_logs(&LogQuery {
                    only_errors: true,
                    limit: 50,
                    ..LogQuery::default()
                })
                .await
                .map(|r| r.entries)
                .unwrap_or_default();
        }
        bundle.overall = rollup_severity(&bundle.alerts, bundle.overall);

        // Mandatory defense-in-depth redaction across entire serialized bundle.
        let mut val = serde_json::to_value(&bundle)?;
        rt.modules.vault_ref().redact_json(&mut val);
        redact_json_value(&mut val);
        serde_json::from_value(val).context("failed re-decoding redacted diagnostic bundle")
    }

    pub fn can_rollback(&self) -> bool {
        let rt = self.runtime.load();
        if rt.modules.control_mcp().can_rollback() {
            return true;
        }
        if self
            .previous_runtime
            .read()
            .ok()
            .is_some_and(|g| g.is_some())
        {
            return true;
        }
        self.store
            .latest_previous_config_yaml(&rt.config_sha256)
            .ok()
            .flatten()
            .is_some()
    }

    /// Atomically builds a new `RuntimeState`, runs a mandatory self-check on all 8
    /// Bagua slots, persists a `0600` backup + active config (if configured), swaps
    /// `ArcSwap<RuntimeState>`, and automatically rolls back on any failure.
    pub async fn apply_new_config(
        &self,
        new_cfg: CardoConfig,
        action: &str,
        plan_id: Option<&str>,
        summary: &str,
    ) -> Result<(String, String, Option<String>)> {
        let _tx_lock = self.config_tx_lock.lock().await;
        let _tx_flag = ConfigTxGuard::acquire(Arc::clone(&self.config_tx_active));

        new_cfg
            .validate()
            .context("new configuration failed validation before hot-reload")?;

        let old_rt = self.runtime.load_full();
        let old_sha = old_rt.config_sha256.clone();

        // Build candidate modules & run self-check BEFORE touching active ArcSwap.
        let new_modules = (self.module_builder)(&new_cfg, self.data_dir.clone())
            .context("failed constructing modules for new configuration")?;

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

        // Re-hydrate persisted probe heartbeats into new MeshSlot.
        if let Ok(hbs) = self.heartbeats.read() {
            for hb in hbs.values() {
                let _ = new_modules.mesh().ingest_probe_heartbeat(hb.clone());
            }
        }

        let new_rt = Arc::new(RuntimeState::new(new_cfg.clone(), new_modules)?);
        let new_sha = new_rt.config_sha256.clone();

        // Write 0600 backup of previous config before mutating disk or live ArcSwap.
        let backup_path = self.write_config_backup(&old_rt.config)?;

        // Persist active config file if configured; if writing fails, abort before swap.
        let new_yaml = new_cfg.to_yaml_string()?;
        if let Some(ref cfg_path) = self.config_path {
            write_file_0600(cfg_path, new_yaml.as_bytes()).with_context(|| {
                format!(
                    "failed persisting active config to {}; keeping previous runtime",
                    cfg_path.display()
                )
            })?;
        }

        // Atomic lock-free swap of Yang-plane runtime snapshot.
        let swapped_old = self.runtime.swap(Arc::clone(&new_rt));
        if let Ok(mut prev) = self.previous_runtime.write() {
            *prev = Some(swapped_old);
        }

        // Record audit snapshot in SQLite and emit audit pulse.
        let _ = self
            .store
            .record_config_snapshot(&new_sha, action, plan_id, summary, &new_yaml);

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
                &old_sha[..old_sha.len().min(12)],
                &new_sha[..new_sha.len().min(12)]
            ),
        });

        info!(
            action = action,
            old_sha = %old_sha,
            new_sha = %new_sha,
            "atomically swapped Cardo RuntimeState"
        );

        Ok((old_sha, new_sha, backup_path))
    }

    /// Restores the previous `RuntimeState` atomically (using `previous_runtime`
    /// or latest previous SQLite config snapshot when needed).
    pub async fn rollback_runtime(&self) -> Result<(String, String)> {
        let _tx_lock = self.config_tx_lock.lock().await;
        let _tx_flag = ConfigTxGuard::acquire(Arc::clone(&self.config_tx_active));

        let current_rt = self.runtime.load_full();

        if let Some(prev_rt) = self
            .previous_runtime
            .write()
            .ok()
            .and_then(|mut g| g.take())
        {
            let restored_sha = prev_rt.config_sha256.clone();
            let yaml = prev_rt.config.to_yaml_string()?;
            if let Some(ref cfg_path) = self.config_path {
                write_file_0600(cfg_path, yaml.as_bytes())?;
            }
            self.runtime.store(prev_rt);
            let _ = self.store.record_config_snapshot(
                &restored_sha,
                "rollback",
                None,
                "rolled back to previous in-memory runtime snapshot",
                &yaml,
            );
            return Ok(("previous_runtime".to_string(), restored_sha));
        }

        if let Some((prev_sha, prev_yaml)) = self
            .store
            .latest_previous_config_yaml(&current_rt.config_sha256)?
        {
            let cfg = CardoConfig::load_from_yaml_str(&prev_yaml)?;
            let modules = (self.module_builder)(&cfg, self.data_dir.clone())?;
            let new_rt = Arc::new(RuntimeState::new(cfg, modules)?);
            if let Some(ref cfg_path) = self.config_path {
                write_file_0600(cfg_path, prev_yaml.as_bytes())?;
            }
            self.runtime.store(new_rt);
            let _ = self.store.record_config_snapshot(
                &prev_sha,
                "rollback",
                None,
                "rolled back from sqlite config snapshot",
                &prev_yaml,
            );
            return Ok(("sqlite_snapshot".to_string(), prev_sha));
        }

        bail!("no previous configuration snapshot available for rollback")
    }

    fn write_config_backup(&self, old_cfg: &CardoConfig) -> Result<Option<String>> {
        let backup_dir = self.data_dir.join("backups");
        ensure_dir_0700(&backup_dir)?;
        let ts = Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
        let path = backup_dir.join(format!("cardo-config-{ts}.yaml"));
        let yaml = old_cfg.to_yaml_string()?;
        write_file_0600(&path, yaml.as_bytes())?;

        // Enforce retention cap on backup files.
        let max_backups = old_cfg.control_mcp.max_backups.max(1);
        if let Ok(entries) = std::fs::read_dir(&backup_dir) {
            let mut files: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|x| x.path()))
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("yaml"))
                .collect();
            files.sort();
            while files.len() > max_backups {
                let oldest = files.remove(0);
                let _ = std::fs::remove_file(oldest);
            }
        }

        Ok(Some(path.display().to_string()))
    }
}

/// Resolves a `SecretRef` via `VaultRefSlot`, falling back to direct `env:`/`file:`
/// resolution ONLY when running against the Wave 1 `StubVaultRef`.
pub fn resolve_secret_value(rt: &RuntimeState, secret_ref: &SecretRef) -> Result<String> {
    match rt.modules.vault_ref().resolve_secret(secret_ref) {
        Ok(val) if !val.trim().is_empty() => Ok(val),
        Ok(_) => bail!("resolved secret is empty"),
        Err(err)
            if rt.modules.vault_ref().manifest().id == "cardo.builtin.vault_ref"
                && err.to_string().contains("stub") =>
        {
            resolve_secret_direct(secret_ref, rt.config.vault.enforce_mode_0600)
        }
        Err(_) => bail!("credential unavailable from vault_ref"),
    }
}

fn resolve_secret_direct(secret_ref: &SecretRef, enforce_0600: bool) -> Result<String> {
    match secret_ref.parse_kind()? {
        SecretRefKind::Env(var) => {
            let val = std::env::var(var)
                .map_err(|_| anyhow::anyhow!("environment credential reference unavailable"))?;
            let trimmed = val.trim().to_string();
            if trimmed.is_empty() {
                bail!("environment credential reference is empty");
            }
            Ok(trimmed)
        }
        SecretRefKind::File { path, extractor } => {
            let p = Path::new(path);
            if enforce_0600 {
                verify_mode_0600(p).map_err(|_| {
                    anyhow::anyhow!("credential file failed 0600 mode verification")
                })?;
            }
            let raw = std::fs::read_to_string(p)
                .map_err(|_| anyhow::anyhow!("credential file could not be read"))?;
            let extracted = match extractor {
                SecretFileExtractor::RawTrimmed => raw.trim().to_string(),
                SecretFileExtractor::JsonKey(key) => {
                    let parsed: serde_json::Value = serde_json::from_str(&raw)
                        .map_err(|_| anyhow::anyhow!("credential JSON parse error"))?;
                    parsed
                        .get(key)
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| anyhow::anyhow!("credential JSON key missing"))?
                        .to_string()
                }
                SecretFileExtractor::EnvKey(key) => {
                    let mut found = None;
                    for line in raw.lines() {
                        let t = line.trim();
                        if t.is_empty() || t.starts_with('#') {
                            continue;
                        }
                        if let Some((k, v)) = t.split_once('=')
                            && k.trim() == key
                        {
                            let cleaned = v.trim().trim_matches('"').trim_matches('\'').to_string();
                            if !cleaned.is_empty() {
                                found = Some(cleaned);
                                break;
                            }
                        }
                    }
                    found.ok_or_else(|| anyhow::anyhow!("credential env key missing"))?
                }
            };
            if extracted.is_empty() {
                bail!("resolved file credential is empty");
            }
            Ok(extracted)
        }
    }
}

fn synthesize_ingress_routes(cfg: &CardoConfig) -> Vec<IngressRouteView> {
    cfg.ingress
        .routes
        .iter()
        .map(|r| IngressRouteView {
            id: r.id.clone(),
            public_host: r.host.clone(),
            path_prefix: r.path_prefix.clone(),
            exposure: r.exposure,
            auth_mode: r.auth_mode.clone(),
            target: r.target_url.clone(),
            health: HealthStatus::Unknown,
            latency_ms: None,
            track: r.track.clone(),
        })
        .collect()
}

fn merge_persisted_heartbeats(
    cfg: &CardoConfig,
    heartbeats: &RwLock<HashMap<String, ProbeHeartbeat>>,
    net_snap: &mut NetworkSnapshot,
) {
    let Ok(guard) = heartbeats.read() else {
        return;
    };
    let existing: HashSet<String> = net_snap.nodes.iter().map(|n| n.id.clone()).collect();
    let now = Utc::now();
    let stale_secs = cfg.mesh.probe_stale_after_secs.max(10) as i64;

    for (node_id, hb) in guard.iter() {
        if existing.contains(node_id) {
            continue;
        }
        let age_secs = now.signed_duration_since(hb.timestamp).num_seconds();
        let reachable = age_secs <= stale_secs;
        let display_name = cfg
            .mesh
            .nodes
            .iter()
            .find(|n| n.id == *node_id)
            .map(|n| n.display_name.clone())
            .unwrap_or_else(|| hb.hostname.clone());

        net_snap.nodes.push(NodeStatus {
            id: hb.node_id.clone(),
            display_name,
            role: hb.role.clone(),
            source: NodeSource::Probe,
            reachable,
            tailscale_ip: hb.tailscale_ip.clone(),
            tailscale_relay: None,
            rtt_ms: None,
            cpu_cores: Some(hb.cpu_cores),
            cpu_user_pct: Some(hb.cpu_user_pct),
            cpu_system_pct: Some(hb.cpu_system_pct),
            cpu_steal_pct: Some(hb.cpu_steal_pct),
            load_1m: Some(hb.load_1m),
            mem_used_mib: Some(hb.mem_used_mib),
            mem_total_mib: Some(hb.mem_total_mib),
            uptime_secs: Some(hb.uptime_secs),
            disks: hb.disks.clone(),
            services: hb.services.clone(),
            rss_kib: hb.rss_kib,
            last_seen: hb.timestamp,
            error: if reachable {
                None
            } else {
                Some(format!("heartbeat stale ({age_secs}s ago)"))
            },
        });
    }
}

fn evaluate_runtime_alerts(
    cfg: &CardoConfig,
    net: &NetworkSnapshot,
    modules: &[cardo_core::model::ModuleStatusView],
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

    for m in modules {
        match &m.health {
            SlotHealth::Healthy => {}
            SlotHealth::Degraded { reason } => {
                alerts.push(AlertBannerItem {
                    id: format!("module-degraded:{}", m.module_id),
                    severity: Severity::Warn,
                    source: format!("slot:{}", m.slot.as_str()),
                    title: format!("Module {} degraded", m.module_id),
                    detail: redact_text(reason),
                    ts: now,
                });
            }
            SlotHealth::Unhealthy { reason } => {
                alerts.push(AlertBannerItem {
                    id: format!("module-unhealthy:{}", m.module_id),
                    severity: Severity::Critical,
                    source: format!("slot:{}", m.slot.as_str()),
                    title: format!("Module {} unhealthy", m.module_id),
                    detail: redact_text(reason),
                    ts: now,
                });
            }
        }
    }

    alerts
}

fn rollup_severity(alerts: &[AlertBannerItem], base: Severity) -> Severity {
    let mut best = match base {
        Severity::Unknown => Severity::Ok,
        other => other,
    };
    for a in alerts {
        match a.severity {
            Severity::Critical => return Severity::Critical,
            Severity::Warn if best == Severity::Ok => best = Severity::Warn,
            _ => {}
        }
    }
    best
}
