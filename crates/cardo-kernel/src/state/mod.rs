//! Dual-plane kernel runtime state (`ArcSwap<RuntimeState>` Yang snapshot +
//! Yin-plane SQLite store, bounded non-blocking pulse channel, collector, and
//! atomic self-checked config hot-swap with auto-rollback).

use crate::store::{DEFAULT_WORKSPACE_ID, KernelStore};
use crate::tenant::{LoginRateLimiter, TenantRouteTable};
use crate::updater::build_update_status_view;
use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use cardo_core::config::{CardoConfig, OutboundConfig, OutboundLane};
use cardo_core::crypto::{ReplayGuard, ensure_dir_0700};
use cardo_core::model::{HubSnapshot, NetworkSnapshot, StreamEvent, UpdateStatusView};
use cardo_core::redact::{redact_text, redact_text_cow};
use cardo_modules::{CardoModules, VaultRefHandle, build_default_modules};
use chrono::Utc;
use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as TokioMutex, OwnedSemaphorePermit, Semaphore, mpsc, watch};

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

pub(super) struct ConfigTxGuard {
    flag: Arc<AtomicBool>,
}

impl ConfigTxGuard {
    pub(super) fn acquire(flag: Arc<AtomicBool>) -> Self {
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
}

mod control;
mod telemetry;

pub use control::resolve_secret_value;
