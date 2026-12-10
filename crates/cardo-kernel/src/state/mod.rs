use crate::store::{DEFAULT_WORKSPACE_ID, KernelStore};
use crate::tenant::{LoginRateLimiter, OperatorTokenTable};
use crate::updater::build_update_status_view;
use anyhow::{Context, Result};
use arc_swap::{ArcSwap, ArcSwapOption};
use cardo_core::config::{CardoConfig, OutboundConfig, OutboundLane};
use cardo_core::crypto::{ReplayGuard, ensure_dir_0700};
use cardo_core::model::{
    HubSnapshot, NetworkSnapshot, ProbeHeartbeat, ProbeLogBatch, StreamEvent, UpdateStatusView,
};
use cardo_core::redact::{redact_text, redact_text_cow};
use cardo_modules::{CardoModules, build_default_modules};
use chrono::Utc;
use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as TokioMutex, Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};

pub type ModuleBuilder = Arc<dyn Fn(&CardoConfig, PathBuf) -> Result<CardoModules> + Send + Sync>;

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
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none());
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

pub struct ActiveStreamGuard {
    active_streams: Arc<AtomicUsize>,
    boot_instant: Instant,
    last_activity_offset_ms: Arc<AtomicU64>,
    streams_drained: Option<Arc<Notify>>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl ActiveStreamGuard {
    pub fn acquire(
        active_streams: Arc<AtomicUsize>,
        boot_instant: Instant,
        last_activity_offset_ms: Arc<AtomicU64>,
    ) -> Self {
        Self::acquire_with_permit(
            active_streams,
            boot_instant,
            last_activity_offset_ms,
            None,
            None,
        )
    }

    fn acquire_with_permit(
        active_streams: Arc<AtomicUsize>,
        boot_instant: Instant,
        last_activity_offset_ms: Arc<AtomicU64>,
        streams_drained: Option<Arc<Notify>>,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        active_streams.fetch_add(1, Ordering::AcqRel);
        last_activity_offset_ms.store(boot_instant.elapsed().as_millis() as u64, Ordering::Release);
        Self {
            active_streams,
            boot_instant,
            last_activity_offset_ms,
            streams_drained,
            _permit: permit,
        }
    }
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self._permit.take();
        self.last_activity_offset_ms.store(
            self.boot_instant.elapsed().as_millis() as u64,
            Ordering::Release,
        );
        if self.active_streams.fetch_sub(1, Ordering::AcqRel) == 1
            && let Some(notify) = &self.streams_drained
        {
            notify.notify_waiters();
        }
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
    pub operator_tokens: Arc<ArcSwap<OperatorTokenTable>>,
    pub login_limiter: Arc<LoginRateLimiter>,
    pub active_streams: Arc<AtomicUsize>,
    streams_drained: Arc<Notify>,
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
    pub hub_snapshot: Arc<ArcSwapOption<HubSnapshot>>,
    pub network_snapshot: Arc<ArcSwapOption<NetworkSnapshot>>,
    pub yin_health_snapshot: Arc<ArcSwap<YinHealthProjection>>,
    pub update_status: Arc<ArcSwap<UpdateStatusView>>,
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
        let initial_tokens = store.load_active_operator_tokens().unwrap_or_default();
        let initial_operator_tokens = Arc::new(OperatorTokenTable::build(&initial_tokens));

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
            operator_tokens: Arc::new(ArcSwap::from(initial_operator_tokens)),
            login_limiter: Arc::new(LoginRateLimiter::default()),
            active_streams: Arc::new(AtomicUsize::new(0)),
            streams_drained: Arc::new(Notify::new()),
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
            hub_snapshot: Arc::new(ArcSwapOption::empty()),
            network_snapshot: Arc::new(ArcSwapOption::empty()),
            yin_health_snapshot: Arc::new(ArcSwap::from_pointee(YinHealthProjection::initial(
                cardo_core::telemetry::read_self_rss_kib(),
                pulse_cap,
            ))),
            update_status: Arc::new(ArcSwap::from_pointee(initial_update)),
            module_builder,
        });

        Ok((state, pulse_rx))
    }

    pub fn invalidate_snapshots(&self) {
        self.network_snapshot.store(None);
        self.hub_snapshot.store(None);
    }

    pub async fn refresh_operator_tokens(&self) -> Result<()> {
        let tokens = self.with_store(|s| s.load_active_operator_tokens()).await?;
        self.operator_tokens
            .store(Arc::new(OperatorTokenTable::build(&tokens)));
        Ok(())
    }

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

    pub fn trigger_pulse_shutdown(&self) {
        let _ = self.pulse_shutdown_tx.send(true);
    }

    pub fn acquire_stream_guard(&self) -> ActiveStreamGuard {
        ActiveStreamGuard::acquire_with_permit(
            Arc::clone(&self.active_streams),
            self.boot_instant,
            Arc::clone(&self.last_activity_offset_ms),
            Some(Arc::clone(&self.streams_drained)),
            None,
        )
    }

    pub fn try_acquire_stream_guard(&self, rt: &RuntimeState) -> Option<ActiveStreamGuard> {
        let permit = Arc::clone(&rt.inflight_limiter).try_acquire_owned().ok()?;
        Some(ActiveStreamGuard::acquire_with_permit(
            Arc::clone(&self.active_streams),
            self.boot_instant,
            Arc::clone(&self.last_activity_offset_ms),
            Some(Arc::clone(&self.streams_drained)),
            Some(permit),
        ))
    }

    pub fn active_stream_count(&self) -> usize {
        self.active_streams.load(Ordering::Acquire)
    }

    pub async fn wait_for_streams_drained(&self, timeout: Duration) -> bool {
        if self.active_stream_count() == 0 {
            return true;
        }
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.streams_drained.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.active_stream_count() == 0 {
                    return;
                }
                notified.await;
            }
        })
        .await
        .is_ok()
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

    pub fn emit_pulse(&self, event: StreamEvent) {
        self.emit_pulse_for_workspace(event, None, None);
    }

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
    pub fn queue_health_summary(&self) -> YinQueueHealthSummary {
        let cap = self.pulse_tx.max_capacity();
        let depth = cap.saturating_sub(self.pulse_tx.capacity());
        YinQueueHealthSummary::compute(depth, cap, self.dropped_event_count())
    }

    pub fn load_yin_health_snapshot(&self) -> Arc<YinHealthProjection> {
        self.yin_health_snapshot.load_full()
    }

    pub fn publish_yin_health_projection(
        &self,
        hub: &HubSnapshot,
        net: &NetworkSnapshot,
    ) -> Arc<YinHealthProjection> {
        let active_streams = self.active_stream_count();
        let queue_health = self.queue_health_summary();
        let rss_kib = cardo_core::telemetry::read_self_rss_kib();
        let mut published: Option<Arc<YinHealthProjection>> = None;
        self.yin_health_snapshot.rcu(|current| {
            let seq = current.snapshot_seq.saturating_add(1);
            let next = Arc::new(current.from_snapshots(
                seq,
                hub,
                net,
                active_streams,
                queue_health.clone(),
                rss_kib,
            ));
            published = Some(Arc::clone(&next));
            next
        });
        published.unwrap_or_else(|| self.load_yin_health_snapshot())
    }

    pub fn publish_yin_heartbeat(&self, hb: &ProbeHeartbeat) -> Arc<YinHealthProjection> {
        let active_streams = self.active_stream_count();
        let queue_health = self.queue_health_summary();
        let rss_kib = cardo_core::telemetry::read_self_rss_kib();
        let mut published: Option<Arc<YinHealthProjection>> = None;
        self.yin_health_snapshot.rcu(|current| {
            let seq = current.snapshot_seq.saturating_add(1);
            let next = Arc::new(current.with_ingested_heartbeat(
                seq,
                hb,
                active_streams,
                queue_health.clone(),
                rss_kib,
            ));
            published = Some(Arc::clone(&next));
            next
        });
        published.unwrap_or_else(|| self.load_yin_health_snapshot())
    }

    pub fn publish_yin_probe_logs(&self, batch: &ProbeLogBatch) -> Arc<YinHealthProjection> {
        let active_streams = self.active_stream_count();
        let queue_health = self.queue_health_summary();
        let rss_kib = cardo_core::telemetry::read_self_rss_kib();
        let mut published: Option<Arc<YinHealthProjection>> = None;
        self.yin_health_snapshot.rcu(|current| {
            let seq = current.snapshot_seq.saturating_add(1);
            let next = Arc::new(current.with_ingested_probe_logs(
                seq,
                batch,
                active_streams,
                queue_health.clone(),
                rss_kib,
            ));
            published = Some(Arc::clone(&next));
            next
        });
        published.unwrap_or_else(|| self.load_yin_health_snapshot())
    }
}

mod control;
mod telemetry;
mod yin_health;

pub use control::resolve_secret_value;
pub use yin_health::{YinHealthProjection, YinNodeHealthSummary, YinQueueHealthSummary};

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::{StatusCode, header};
    use axum::routing::get;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn build_proxy_http_client_does_not_follow_302_redirect() -> Result<()> {
        let target_hits = Arc::new(AtomicUsize::new(0));
        let hits_for_route = Arc::clone(&target_hits);

        let app = Router::new()
            .route(
                "/redirect",
                get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/target")]) }),
            )
            .route(
                "/target",
                get(move || {
                    let hits = Arc::clone(&hits_for_route);
                    async move {
                        hits.fetch_add(1, Ordering::AcqRel);
                        StatusCode::OK
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = build_proxy_http_client(None, true)?;
        let resp = client.get(format!("http://{addr}/redirect")).send().await?;

        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
        assert_eq!(
            resp.headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("/target")
        );
        assert_eq!(target_hits.load(Ordering::Acquire), 0);

        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn wait_for_streams_drained_wakes_immediately_without_lost_wakeup() -> Result<()> {
        let unique = format!(
            "cardo-drain-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        );
        let data_dir = std::env::temp_dir().join(unique);
        tokio::fs::create_dir_all(&data_dir).await?;

        let mut cfg = CardoConfig::default();
        cfg.server.data_dir = data_dir.clone();
        let (state, _pulse_rx) = KernelState::initialize(cfg, None)?;

        assert!(
            state
                .wait_for_streams_drained(Duration::from_millis(50))
                .await
        );

        let guard_one = state.acquire_stream_guard();
        let guard_two = state.acquire_stream_guard();
        assert_eq!(state.active_stream_count(), 2);

        let state_waiter = Arc::clone(&state);
        let waiter = tokio::spawn(async move {
            let started = Instant::now();
            let drained = state_waiter
                .wait_for_streams_drained(Duration::from_secs(5))
                .await;
            (drained, started.elapsed())
        });

        tokio::task::yield_now().await;
        drop(guard_one);
        assert_eq!(state.active_stream_count(), 1);
        assert!(!waiter.is_finished());

        drop(guard_two);
        let (drained, elapsed) = waiter.await?;
        assert!(drained);
        assert!(elapsed < Duration::from_millis(500));

        let guard_timeout = state.acquire_stream_guard();
        assert!(
            !state
                .wait_for_streams_drained(Duration::from_millis(20))
                .await
        );
        drop(guard_timeout);
        assert!(
            state
                .wait_for_streams_drained(Duration::from_millis(50))
                .await
        );

        for _ in 0..32 {
            let guard_race = state.acquire_stream_guard();
            let dropper = tokio::spawn(async move {
                tokio::task::yield_now().await;
                drop(guard_race);
            });
            let drained_race = state.wait_for_streams_drained(Duration::from_secs(2)).await;
            dropper.await?;
            assert!(drained_race);
        }

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
        Ok(())
    }
}
