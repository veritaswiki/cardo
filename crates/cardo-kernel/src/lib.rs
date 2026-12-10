pub mod api;
pub mod http_util;
pub mod proxy;
pub mod state;
pub mod store;
pub mod tenant;
pub mod updater;

use anyhow::{Context, Result};
use cardo_core::config::CardoConfig;
use cardo_core::exec::shutdown_signal;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tracing::info;

pub use api::build_router;
pub use state::{
    ActiveStreamGuard, KernelState, ModuleBuilder, PulseEnvelope, RollbackError, RuntimeState,
    YinHealthProjection, YinNodeHealthSummary, YinQueueHealthSummary,
};
pub use store::{ConfigAuditRow, DEFAULT_WORKSPACE_ID, KernelStore, MetricPoint};
pub use tenant::{LoginRateLimiter, OperatorTokenEntry, OperatorTokenTable};

pub async fn spawn_test_server(
    config: CardoConfig,
    config_path: Option<PathBuf>,
    module_builder: Option<ModuleBuilder>,
) -> Result<(
    SocketAddr,
    Arc<KernelState>,
    tokio::sync::oneshot::Sender<()>,
)> {
    let (state, pulse_rx) = match module_builder {
        Some(builder) => KernelState::initialize_with_builder(config, config_path, builder)?,
        None => KernelState::initialize(config, config_path)?,
    };
    let pulse_task = state.spawn_pulse_consumer(pulse_rx);
    let _ = state.collect_snapshots_once().await;

    let router = build_router(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("failed binding ephemeral loopback listener")?;
    let bound_addr = listener.local_addr()?;

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let state_shutdown = Arc::clone(&state);
    tokio::spawn(async move {
        let state_graceful = Arc::clone(&state_shutdown);
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
                state_graceful.trigger_shutdown();
            })
            .await;
        let _ = state_shutdown
            .wait_for_streams_drained(Duration::from_secs(2))
            .await;
        state_shutdown.trigger_pulse_shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(2), pulse_task).await;
    });

    Ok((bound_addr, state, tx))
}

pub async fn run_server(config: CardoConfig, config_path: Option<PathBuf>) -> Result<()> {
    let bind_host = config.server.bind_host.clone();
    let port = config.server.port;
    let drain_secs = config.server.drain_timeout_secs.max(1);

    let (state, pulse_rx) = KernelState::initialize(config, config_path)?;
    let pulse_task = state.spawn_pulse_consumer(pulse_rx);
    let _ = state.collect_snapshots_once().await;
    let mut collector_task = state.spawn_periodic_collector();

    let addr_str = if bind_host.contains(':') && !bind_host.starts_with('[') {
        format!("[{bind_host}]:{port}")
    } else {
        format!("{bind_host}:{port}")
    };
    let listener = TcpListener::bind(&addr_str)
        .await
        .with_context(|| format!("failed binding Cardo listener on {addr_str}"))?;
    let local_addr = listener.local_addr()?;

    info!(
        addr = %local_addr,
        version = cardo_core::CARDO_VERSION,
        "cardo microkernel listening"
    );

    let router = build_router(Arc::clone(&state));
    let state_for_drain = Arc::clone(&state);
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            let state_watchdog = Arc::clone(&state_for_drain);
            tokio::spawn(async move {
                let _ = state_watchdog
                    .wait_for_streams_drained(Duration::from_secs(drain_secs))
                    .await;
                state_watchdog.trigger_shutdown();
            });
        })
        .await
        .context("cardo HTTP server terminated with error")?;

    state.trigger_shutdown();
    if tokio::time::timeout(Duration::from_secs(drain_secs.min(5)), &mut collector_task)
        .await
        .is_err()
    {
        collector_task.abort();
    }

    let _ = state
        .wait_for_streams_drained(Duration::from_secs(drain_secs))
        .await;

    state.trigger_pulse_shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(drain_secs.min(5)), pulse_task).await;

    info!(
        remaining_streams = state.active_stream_count(),
        dropped_events = state.dropped_event_count(),
        "cardo microkernel shut down cleanly"
    );
    Ok(())
}
