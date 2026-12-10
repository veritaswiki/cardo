mod cli;

use crate::cli::{
    Cli, ProbeCommand, ProbeTargets, SelfUpdateArgs, build_self_update_options,
    validate_probe_targets,
};
use anyhow::Result;
use cardo_core::exec::shutdown_signal;
use cardo_core::redact::redact_text;
use cardo_core::telemetry::{CpuSample, read_hostname, read_proc_stat_cpu};
use cardo_core::update::run_component_self_update;
use cardo_core::zeroize_secret::ZeroizingString;
use cardo_probe::{
    BackoffState, IncrementalLogTailer, build_probe_http_client, push_probe_cycle,
    resolve_hmac_secret,
};
use clap::Parser;
use std::time::Duration;
use tracing::{info, warn};

struct ProbeRunner {
    cli: Cli,
    targets: ProbeTargets,
    hmac_secret: ZeroizingString,
    client: reqwest::Client,
    prev_cpu: Option<CpuSample>,
    tailer: IncrementalLogTailer,
    backoff: BackoffState,
}

impl ProbeRunner {
    fn new(cli: Cli, targets: ProbeTargets) -> Result<Self> {
        let hmac_secret = resolve_hmac_secret(
            cli.hmac_secret_file.as_deref(),
            cli.hmac_secret_env.as_deref(),
        )?;
        let client = build_probe_http_client(cli.proxy_url.as_deref())?;
        let backoff = BackoffState::new(cli.interval_secs, cli.max_backoff_secs);
        Ok(Self {
            cli,
            targets,
            hmac_secret,
            client,
            prev_cpu: read_proc_stat_cpu("cpu"),
            tailer: IncrementalLogTailer::new(),
            backoff,
        })
    }

    async fn push_cycle(&mut self, send_empty_log_batch: bool) -> Result<(bool, usize)> {
        push_probe_cycle(
            &self.client,
            &self.targets.hub_url,
            &self.targets.node_id,
            &self.cli.role,
            &self.hmac_secret,
            &mut self.prev_cpu,
            &mut self.tailer,
            &self.targets.log_specs,
            &self.cli.systemd_units,
            send_empty_log_batch,
        )
        .await
    }

    async fn run(mut self) -> Result<()> {
        info!(
            node_id = %self.targets.node_id,
            role = %self.cli.role,
            interval_secs = self.cli.interval_secs,
            log_files = self.targets.log_specs.len(),
            systemd_units = self.cli.systemd_units.len(),
            "cardo-probe started"
        );
        if self.cli.once {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let (_ok, sent_logs) = self.push_cycle(true).await?;
            info!(node_id = %self.targets.node_id, sent_logs, "cardo-probe --once completed");
            return Ok(());
        }
        loop {
            let wait = match self.push_cycle(false).await {
                Ok((_, sent_logs)) => {
                    if self.backoff.consecutive_failures() > 0 {
                        info!(node_id = %self.targets.node_id, "reconnected to cardo hub");
                    }
                    if sent_logs > 0 {
                        info!(node_id = %self.targets.node_id, sent_logs, "pushed redacted probe logs");
                    }
                    self.backoff.on_success()
                }
                Err(err) => {
                    let d = self.backoff.on_failure();
                    warn!(
                        node_id = %self.targets.node_id,
                        error = %redact_text(&err.to_string()),
                        failures = self.backoff.consecutive_failures(),
                        next_retry_secs = d.as_secs(),
                        "probe push failed, backing off"
                    );
                    d
                }
            };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = shutdown_signal() => { info!("cardo-probe shutting down"); break; }
            }
        }
        Ok(())
    }
}

async fn run_self_update(args: SelfUpdateArgs) -> Result<()> {
    let pretty = args.json;
    let github_token = std::env::var("CARDO_GITHUB_TOKEN")
        .ok()
        .or_else(|| std::env::var("GITHUB_TOKEN").ok());
    let outcome = run_component_self_update(&build_self_update_options(args, github_token)).await?;
    println!(
        "{}",
        if pretty {
            serde_json::to_string_pretty(&outcome)?
        } else {
            serde_json::to_string(&outcome)?
        }
    );
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "cardo_probe=info".into()),
        )
        .init();
    let cli = Cli::parse();
    if let Some(ProbeCommand::SelfUpdate(args)) = cli.command {
        return run_self_update(args).await;
    }
    let targets = validate_probe_targets(&cli, &read_hostname("edge-node"))?;
    ProbeRunner::new(cli, targets)?.run().await
}
