//! `cardo-kernel` library: Yang/Yin dual-plane microkernel runtime, lock-free
//! `ArcSwap<RuntimeState>` routing, SQLite WAL Yin store, embedded desktop UI,
//! and idle-aware incremental self-updater.

pub mod api;
pub mod proxy;
pub mod state;
pub mod store;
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
pub use state::{ActiveStreamGuard, KernelState, ModuleBuilder, RuntimeState};
pub use store::{ConfigAuditRow, KernelStore, MetricPoint};

/// Spawns a live Cardo HTTP listener on `addr` (e.g., `127.0.0.1:0` in tests),
/// starts Yin-plane background pulse consumer and returns `(bound_addr, state, shutdown_tx)`.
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
    state.spawn_pulse_consumer(pulse_rx);
    let _ = state.collect_snapshots_once().await;

    let router = build_router(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("failed binding ephemeral loopback listener")?;
    let bound_addr = listener.local_addr()?;

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });

    Ok((bound_addr, state, tx))
}

/// Runs the production Cardo server until SIGINT/SIGTERM, then drains active
/// streams cleanly up to `config.server.drain_timeout_secs`.
pub async fn run_server(config: CardoConfig, config_path: Option<PathBuf>) -> Result<()> {
    let bind_host = config.server.bind_host.clone();
    let port = config.server.port;
    let drain_secs = config.server.drain_timeout_secs.max(1);

    let (state, pulse_rx) = KernelState::initialize(config, config_path)?;
    let _pulse_task = state.spawn_pulse_consumer(pulse_rx);
    let _ = state.collect_snapshots_once().await;
    let collector_task = state.spawn_periodic_collector();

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
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("cardo HTTP server terminated with error")?;

    collector_task.abort();

    // Wait gracefully for active Yang streams to drain up to drain_timeout_secs.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(drain_secs);
    while state.active_stream_count() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    info!(
        remaining_streams = state.active_stream_count(),
        dropped_events = state.dropped_event_count(),
        "cardo microkernel shut down cleanly"
    );
    Ok(())
}
