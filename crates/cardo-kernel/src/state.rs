//! Dual-plane kernel runtime state (`ArcSwap<RuntimeState>` Yang snapshot +
//! Yin-plane SQLite store, bounded non-blocking pulse channel, collector, and
//! atomic self-checked config hot-swap with auto-rollback).

use crate::store::{DEFAULT_WORKSPACE_ID, KernelStore, MetricPoint};
use crate::tenant::{LoginRateLimiter, TenantRouteTable};
use crate::updater::build_update_status_view;
use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use cardo_core::config::{
    CardoConfig, OutboundConfig, OutboundLane, SecretRef, consume_config_backup,
    list_config_backups, write_config_backup,
};
use cardo_core::crypto::{ReplayGuard, ensure_dir_0700, write_file_0600};
use cardo_core::model::{
    AlertBannerItem, DiagnosticBundle, ErrorClass, HubSnapshot, LogEntry, LogQuery, LogsResponse,
    NetworkSnapshot, NodeSource, Severity, StreamEvent, StreamKind, UpdateStatusView,
};
use cardo_core::module::{RollbackReceipt, RuntimeContext, SlotHealth};
use cardo_core::redact::{redact_json_value, redact_text, redact_text_cow};
use cardo_modules::{CardoModules, VaultRefHandle, build_default_modules};
use chrono::Utc;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as TokioMutex, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tracing::{info, warn};

pub type ModuleBuilder = Arc<dyn Fn(&CardoConfig, PathBuf) -> Result<CardoModules> + Send + Sync>;

/// Typed failure classification for `KernelState::rollback_config` so HTTP and
/// Control MCP callers map policy blocks, missing backups, and self-check errors consistently.
#[derive(Debug, Clone)]
pub enum RollbackError {
    PolicyBlocked(String),
    Unavailable(String),
    SelfCheckFailed(String),
    Internal(String),
}

impl std::fmt::Display for RollbackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PolicyBlocked(m)
            | Self::Unavailable(m)
            | Self::SelfCheckFailed(m)
            | Self::Internal(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for RollbackError {}

fn build_proxy_http_client(
    proxy_url: Option<&str>,
    disable_keepalive: bool,
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder().connect_timeout(Duration::from_secs(10));
    if disable_keepalive {
        builder = builder.pool_max_idle_per_host(0);
    }
    if let Some(raw_proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        let proxy = reqwest::Proxy::all(raw_proxy).with_context(|| {
            format!(
                "failed configuring outbound proxy '{}'",
                redact_text(raw_proxy)
            )
        })?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .context("failed building outbound proxy HTTP client")
}

/// 3-lane outbound HTTP client pool swapped atomically via `ArcSwap<RuntimeState>`.
/// - Lane 1 (`LoopbackOrLan`): always direct (`no_proxy`), zero loop risk
/// - Lane 2 (`Tailnet`): optional loopback SOCKS5/HTTP userspace `tsnet` bridge
/// - Lane 3 (`External`): optional loopback proxy (e.g. Bettbox/Mihomo mixed port)
pub struct OutboundClients {
    loopback_no_keepalive: reqwest::Client,
    loopback_keepalive: reqwest::Client,
    tailnet_no_keepalive: reqwest::Client,
    tailnet_keepalive: reqwest::Client,
    external_no_keepalive: reqwest::Client,
    external_keepalive: reqwest::Client,
}

impl OutboundClients {
    pub fn from_config(cfg: &OutboundConfig) -> Result<Self> {
        let loopback_no_keepalive = build_proxy_http_client(None, true)?;
        let loopback_keepalive = build_proxy_http_client(None, false)?;

        let tailnet_proxy = cfg
            .tailnet_socks_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (tailnet_no_keepalive, tailnet_keepalive) = match tailnet_proxy {
            Some(url) => (
                build_proxy_http_client(Some(url), true)?,
                build_proxy_http_client(Some(url), false)?,
            ),
            None => (loopback_no_keepalive.clone(), loopback_keepalive.clone()),
        };

        let external_proxy = cfg
            .external_proxy_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (external_no_keepalive, external_keepalive) = match external_proxy {
            Some(url) => (
                build_proxy_http_client(Some(url), true)?,
                build_proxy_http_client(Some(url), false)?,
            ),
            None => (loopback_no_keepalive.clone(), loopback_keepalive.clone()),
        };

        Ok(Self {
            loopback_no_keepalive,
            loopback_keepalive,
            tailnet_no_keepalive,
            tailnet_keepalive,
            external_no_keepalive,
            external_keepalive,
        })
    }

    pub fn select(&self, lane: OutboundLane, disable_keepalive: bool) -> &reqwest::Client {
        match (lane, disable_keepalive) {
            (OutboundLane::LoopbackOrLan, true) => &self.loopback_no_keepalive,
            (OutboundLane::LoopbackOrLan, false) => &self.loopback_keepalive,
            (OutboundLane::Tailnet, true) => &self.tailnet_no_keepalive,
            (OutboundLane::Tailnet, false) => &self.tailnet_keepalive,
            (OutboundLane::External, true) => &self.external_no_keepalive,
            (OutboundLane::External, false) => &self.external_keepalive,
        }
    }
}

/// Immutable Yang-plane snapshot swapped atomically via `ArcSwap`.
pub struct RuntimeState {
    pub config: CardoConfig,
    pub modules: CardoModules,
    pub outbound_clients: OutboundClients,
    pub inflight_limiter: Arc<Semaphore>,
    pub loaded_at: chrono::DateTime<Utc>,
    pub config_sha256: String,
}

impl RuntimeState {
    pub fn new(config: CardoConfig, modules: CardoModules) -> Result<Self> {
        let config_sha256 = config.canonical_sha256()?;
        let outbound_clients = OutboundClients::from_config(&config.outbound)?;
        let max_inflight = config.server.max_inflight_streams.max(1);
        Ok(Self {
            config,
            modules,
            outbound_clients,
            inflight_limiter: Arc::new(Semaphore::new(max_inflight)),
            loaded_at: Utc::now(),
            config_sha256,
        })
    }
}

/// RAII guard tracking an active Yang-plane request or SSE stream.
/// Decrements `active_streams`, releases any bounded inflight semaphore permit,
/// and updates monotonic `last_activity_offset_ms` on drop.
pub struct ActiveStreamGuard {
    active_streams: Arc<AtomicUsize>,
    boot_instant: Instant,
    last_activity_offset_ms: Arc<AtomicU64>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl ActiveStreamGuard {
    pub fn acquire(
        active_streams: Arc<AtomicUsize>,
        boot_instant: Instant,
        last_activity_offset_ms: Arc<AtomicU64>,
    ) -> Self {
        Self::acquire_with_permit(active_streams, boot_instant, last_activity_offset_ms, None)
    }

    fn acquire_with_permit(
        active_streams: Arc<AtomicUsize>,
        boot_instant: Instant,
        last_activity_offset_ms: Arc<AtomicU64>,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        active_streams.fetch_add(1, Ordering::AcqRel);
        last_activity_offset_ms.store(boot_instant.elapsed().as_millis() as u64, Ordering::Release);
        Self {
            active_streams,
            boot_instant,
            last_activity_offset_ms,
            _permit: permit,
        }
    }
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        // Release the concurrency permit BEFORE decrementing `active_streams` so observing
        // `active_stream_count() == 0` strictly guarantees permit availability.
        self._permit.take();
        self.last_activity_offset_ms.store(
            self.boot_instant.elapsed().as_millis() as u64,
            Ordering::Release,
        );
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

#[derive(Debug, Clone)]
pub struct PulseEnvelope {
    pub event: StreamEvent,
    pub workspace_id: Option<String>,
    pub used_token_id: Option<String>,
}

pub struct KernelState {
    pub runtime: Arc<ArcSwap<RuntimeState>>,
    pub tenant_routes: Arc<ArcSwap<TenantRouteTable>>,
    pub login_limiter: Arc<LoginRateLimiter>,
    pub active_streams: Arc<AtomicUsize>,
    boot_instant: Instant,
    pub last_activity_offset_ms: Arc<AtomicU64>,
    pub dropped_events: Arc<AtomicU64>,
    pub config_tx_active: Arc<AtomicBool>,
    pub config_tx_lock: TokioMutex<()>,
    pub config_path: Option<PathBuf>,
    pub data_dir: PathBuf,
    pub store: Arc<KernelStore>,
    pub replay_guard: Arc<ReplayGuard>,
    pub pulse_tx: mpsc::Sender<PulseEnvelope>,
    shutdown_tx: watch::Sender<bool>,
    pulse_shutdown_tx: watch::Sender<bool>,
    pub hub_snapshot: Arc<RwLock<Option<HubSnapshot>>>,
    pub network_snapshot: Arc<RwLock<Option<NetworkSnapshot>>>,
    pub update_status: Arc<RwLock<UpdateStatusView>>,
    module_builder: ModuleBuilder,
}

impl KernelState {
    pub fn initialize(
        config: CardoConfig,
        config_path: Option<PathBuf>,
    ) -> Result<(Arc<Self>, mpsc::Receiver<PulseEnvelope>)> {
        let builder: ModuleBuilder = Arc::new(build_default_modules);
        Self::initialize_with_builder(config, config_path, builder)
    }

    pub fn initialize_with_builder(
        config: CardoConfig,
        config_path: Option<PathBuf>,
        module_builder: ModuleBuilder,
    ) -> Result<(Arc<Self>, mpsc::Receiver<PulseEnvelope>)> {
        config.validate()?;
        let data_dir = config.server.data_dir.clone();
        ensure_dir_0700(&data_dir)?;

        let store = Arc::new(KernelStore::open(
            &data_dir,
            config.ledger.sqlite_path.as_deref(),
            config.ledger.retention_days,
        )?);

        let initial_hbs = store
            .list_heartbeats(Some(DEFAULT_WORKSPACE_ID))
            .unwrap_or_default();
        let modules = (module_builder)(&config, data_dir.clone())?;
        for (hb, received_at) in initial_hbs.into_values() {
            let _ = modules.mesh().ingest_probe_heartbeat_at(hb, received_at);
        }

        let initial_rt = Arc::new(RuntimeState::new(config.clone(), modules)?);
        let initial_workspaces = store.load_all_workspaces().unwrap_or_default();
        let initial_tokens = store.load_active_api_tokens().unwrap_or_default();
        let vault_handle: Arc<dyn cardo_core::module::VaultRefSlot> = Arc::new(
            VaultRefHandle::new(Arc::clone(&initial_rt.modules.registry().vault_ref)),
        );
        let initial_tenant_routes = Arc::new(TenantRouteTable::build(
            &initial_workspaces,
            &initial_tokens,
            &initial_rt.config,
            vault_handle,
        ));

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
        let (pulse_tx, pulse_rx) = mpsc::channel::<PulseEnvelope>(pulse_cap);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let (pulse_shutdown_tx, _pulse_shutdown_rx) = watch::channel(false);

        let initial_update = build_update_status_view(&config.update, 0, 0, false, None, None);

        let state = Arc::new(Self {
            runtime: Arc::new(ArcSwap::from(initial_rt)),
            tenant_routes: Arc::new(ArcSwap::from(initial_tenant_routes)),
            login_limiter: Arc::new(LoginRateLimiter::default()),
            active_streams: Arc::new(AtomicUsize::new(0)),
            boot_instant: Instant::now(),
            last_activity_offset_ms: Arc::new(AtomicU64::new(0)),
            dropped_events: Arc::new(AtomicU64::new(0)),
            config_tx_active: Arc::new(AtomicBool::new(false)),
            config_tx_lock: TokioMutex::new(()),
            config_path,
            data_dir,
            store,
            replay_guard: Arc::new(ReplayGuard::new(config.identity.probe_replay_window_secs)),
            pulse_tx,
            shutdown_tx,
            pulse_shutdown_tx,
            hub_snapshot: Arc::new(RwLock::new(None)),
            network_snapshot: Arc::new(RwLock::new(None)),
            update_status: Arc::new(RwLock::new(initial_update)),
            module_builder,
        });

        Ok((state, pulse_rx))
    }

    /// Reloads all workspaces and active PATs from SQLite and atomically swaps
    /// `ArcSwap<TenantRouteTable>` so Yang proxy traffic reflects changes lock-free.
    pub async fn refresh_tenant_routes(&self) -> Result<()> {
        let rt = self.runtime.load_full();
        let (workspaces, tokens) = self
            .with_store(|s| {
                let ws = s.load_all_workspaces()?;
                let toks = s.load_active_api_tokens()?;
                Ok((ws, toks))
            })
            .await?;
        let vault_handle: Arc<dyn cardo_core::module::VaultRefSlot> = Arc::new(
            VaultRefHandle::new(Arc::clone(&rt.modules.registry().vault_ref)),
        );
        let table = TenantRouteTable::build(&workspaces, &tokens, &rt.config, vault_handle);
        self.tenant_routes.store(Arc::new(table));
        Ok(())
    }

    /// Runs a blocking SQLite `KernelStore` operation on Tokio's dedicated blocking pool
    /// so async Yin/Yang worker threads never stall on SQLite I/O or mutex locks.
    pub async fn with_store<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&KernelStore) -> Result<T> + Send + 'static,
    {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || f(&store))
            .await
            .context("sqlite worker task panicked")?
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Signals the Yin-plane pulse consumer to drain all remaining queued pulses
    /// and exit. MUST only be called AFTER HTTP/SSE streams have finished emitting
    /// their final `StreamEvent`s so zero final pulses are lost on shutdown.
    pub fn trigger_pulse_shutdown(&self) {
        let _ = self.pulse_shutdown_tx.send(true);
    }

    pub fn acquire_stream_guard(&self) -> ActiveStreamGuard {
        ActiveStreamGuard::acquire(
            Arc::clone(&self.active_streams),
            self.boot_instant,
            Arc::clone(&self.last_activity_offset_ms),
        )
    }

    /// Acquires a bounded Yang-plane inflight stream permit from the live
    /// `RuntimeState::inflight_limiter` semaphore. Returns `None` immediately
    /// without blocking when `server.max_inflight_streams` is saturated.
    pub fn try_acquire_stream_guard(&self, rt: &RuntimeState) -> Option<ActiveStreamGuard> {
        let permit = Arc::clone(&rt.inflight_limiter).try_acquire_owned().ok()?;
        Some(ActiveStreamGuard::acquire_with_permit(
            Arc::clone(&self.active_streams),
            self.boot_instant,
            Arc::clone(&self.last_activity_offset_ms),
            Some(permit),
        ))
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
        let now_ms = self.boot_instant.elapsed().as_millis() as u64;
        let last_ms = self.last_activity_offset_ms.load(Ordering::Acquire);
        now_ms.saturating_sub(last_ms) / 1000
    }

    pub fn is_config_tx_active(&self) -> bool {
        self.config_tx_active.load(Ordering::Acquire)
    }

    /// Non-blocking Yang -> Yin pulse emission on the default workspace. On full bounded
    /// channel, increments `dropped_events` and NEVER blocks the Yang data plane.
    pub fn emit_pulse(&self, event: StreamEvent) {
        self.emit_pulse_for_workspace(event, None, None);
    }

    /// Non-blocking Yang -> Yin pulse emission tagged with an optional tenant `workspace_id`
    /// and optional API `used_token_id` for asynchronous `last_used_at` tracking.
    pub fn emit_pulse_for_workspace(
        &self,
        mut event: StreamEvent,
        workspace_id: Option<String>,
        used_token_id: Option<String>,
    ) {
        if let Cow::Owned(clean) = redact_text_cow(&event.redacted_summary) {
            event.redacted_summary = clean;
        }
        let env = PulseEnvelope {
            event,
            workspace_id,
            used_token_id,
        };
        if self.pulse_tx.try_send(env).is_err() {
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
    }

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
                            store_bg.touch_api_tokens_last_used(&used_tokens, Utc::now())
                    {
                        warn!(
                            error = %redact_text(&err.to_string()),
                            "sqlite touch_api_tokens_last_used failed"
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

fn evaluate_runtime_alerts(cfg: &CardoConfig, net: &NetworkSnapshot) -> Vec<AlertBannerItem> {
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
