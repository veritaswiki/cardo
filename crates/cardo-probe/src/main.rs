//! Cardo ultra-lightweight edge telemetry & redacted log forwarder (`cardo-probe`).
//! Single-threaded Tokio runtime targeting < 8 MiB RSS on micro-RAM edge nodes.

use anyhow::{Result, bail};
use cardo_core::CARDO_VERSION;
use cardo_core::exec::shutdown_signal;
use cardo_core::redact::redact_text;
use cardo_core::telemetry::{is_valid_unit_name, read_hostname, read_proc_stat_cpu};
use cardo_core::update::{ComponentUpdateOptions, IdleGateConfig, run_component_self_update};
use cardo_probe::{
    BackoffState, IncrementalLogTailer, LogFileSpec, build_probe_http_client, push_probe_cycle,
    resolve_hmac_secret,
};
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;
use std::time::Duration;
use tracing::{info, warn};

/// Ultra-lightweight edge telemetry & redacted log probe for Cardo (< 8 MiB RSS).
#[derive(Parser, Debug)]
#[command(name = "cardo-probe", version = CARDO_VERSION, about)]
struct Cli {
    /// Cardo hub base URL (e.g. https://hub.cardo.example or http://100.64.0.10:18080)
    #[arg(long, env = "CARDO_HUB_URL")]
    hub_url: Option<String>,

    /// Node identifier matching hub mesh config
    #[arg(long, env = "CARDO_NODE_ID")]
    node_id: Option<String>,

    /// Node role label (e.g. relay, edge, workstation)
    #[arg(long, env = "CARDO_NODE_ROLE", default_value = "edge")]
    role: String,

    /// Path to 0600 file containing shared HMAC-SHA256 secret
    #[arg(long, env = "CARDO_PROBE_HMAC_SECRET_FILE")]
    hmac_secret_file: Option<PathBuf>,

    /// Environment variable name containing shared HMAC-SHA256 secret
    #[arg(long, env = "CARDO_PROBE_HMAC_SECRET_ENV")]
    hmac_secret_env: Option<String>,

    /// Heartbeat and log push interval in seconds
    #[arg(long, env = "CARDO_INTERVAL_SECS", default_value_t = 15)]
    interval_secs: u64,

    /// Maximum exponential backoff interval in seconds on hub errors
    #[arg(long, env = "CARDO_MAX_BACKOFF_SECS", default_value_t = 300)]
    max_backoff_secs: u64,

    /// Allowlisted log files to tail incrementally (repeatable; `/path` or `service:/path`)
    #[arg(long = "log-file")]
    log_files: Vec<String>,

    /// Allowlisted systemd units to monitor & tail (repeatable)
    #[arg(long = "systemd-unit")]
    systemd_units: Vec<String>,

    /// Optional outbound proxy URL (e.g. `socks5h://127.0.0.1:7891`)
    #[arg(long, env = "CARDO_PROXY_URL")]
    proxy_url: Option<String>,

    /// Send 1 signed heartbeat + 1 signed log batch and exit 0
    #[arg(long, default_value_t = false)]
    once: bool,

    #[command(subcommand)]
    command: Option<ProbeCommand>,
}

#[derive(Subcommand, Debug)]
enum ProbeCommand {
    /// Idle-aware signed incremental self-update (socks5h:// + Ed25519 + .bak rollback)
    #[command(disable_version_flag = true)]
    SelfUpdate(SelfUpdateArgs),
}

#[derive(Args, Debug)]
struct SelfUpdateArgs {
    /// Check formal release availability without mutating installed binary
    #[arg(long, default_value_t = false, conflicts_with_all = ["apply", "rollback"])]
    check: bool,

    /// Download, verify Ed25519 signature, and atomically swap binary
    #[arg(long, default_value_t = false, conflicts_with_all = ["check", "rollback"])]
    apply: bool,

    /// Restore `.bak` binary saved prior to the last update
    #[arg(long, default_value_t = false, conflicts_with_all = ["check", "apply"])]
    rollback: bool,

    /// GitHub `owner/name` repository hosting formal releases
    #[arg(long, env = "CARDO_UPDATE_REPO", default_value = "example-org/cardo")]
    repo: String,

    /// GitHub REST API base URL
    #[arg(
        long,
        env = "CARDO_UPDATE_API_BASE",
        default_value = "https://api.github.com"
    )]
    api_base: String,

    /// Proxy URL for update checks/downloads (`socks5h://...` or `http://...`)
    #[arg(long, env = "CARDO_PROXY_URL")]
    proxy_url: Option<String>,

    /// Trusted publisher Ed25519 public key (64 hex chars)
    #[arg(long, env = "CARDO_UPDATE_PUBKEY_HEX")]
    pubkey_hex: Option<String>,

    /// Pin to a specific stable SemVer version
    #[arg(long)]
    version: Option<String>,

    /// Override target binary path on disk
    #[arg(long)]
    bin_path: Option<PathBuf>,

    /// Idle window start (UTC HH:MM)
    #[arg(long, default_value = "03:00")]
    window_start: String,

    /// Idle window end (UTC HH:MM)
    #[arg(long, default_value = "05:00")]
    window_end: String,

    /// Minimum quiet seconds before switching
    #[arg(long, default_value_t = 120)]
    min_idle_secs: u64,

    /// Bypass IdleGate window for manual operator-triggered updates
    #[arg(long, default_value_t = false)]
    force_idle: bool,

    /// Emit JSON outcome report
    #[arg(long, default_value_t = false)]
    json: bool,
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
        let github_token = std::env::var("CARDO_GITHUB_TOKEN")
            .ok()
            .or_else(|| std::env::var("GITHUB_TOKEN").ok());
        let check_only = args.check || (!args.apply && !args.rollback);
        let outcome = run_component_self_update(&ComponentUpdateOptions {
            component: "cardo-probe".to_string(),
            current_version: CARDO_VERSION.to_string(),
            repo: args.repo,
            api_base: args.api_base,
            publisher_pubkey_hex: args.pubkey_hex,
            proxy_url: args.proxy_url,
            idle_gate: IdleGateConfig {
                window_start_hhmm: args.window_start,
                window_end_hhmm: args.window_end,
                min_idle_secs: args.min_idle_secs,
            },
            target_version: args.version,
            check_only,
            rollback: args.rollback,
            bin_path: args.bin_path,
            force_idle: args.force_idle,
            active_streams: 0,
            idle_for_secs: args.min_idle_secs,
            config_tx_active: false,
            github_token,
            verify_staged_binary: true,
        })
        .await?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        } else {
            println!("{}", serde_json::to_string(&outcome)?);
        }
        return Ok(());
    }

    let Some(hub_url) = cli
        .hub_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        bail!("missing required --hub-url <URL> or CARDO_HUB_URL");
    };

    for unit in &cli.systemd_units {
        if !is_valid_unit_name(unit) {
            bail!("invalid --systemd-unit name '{unit}'");
        }
    }

    let log_specs: Vec<LogFileSpec> = cli
        .log_files
        .iter()
        .map(|raw| LogFileSpec::parse(raw))
        .collect::<Result<Vec<_>>>()?;

    let hmac_secret = resolve_hmac_secret(
        cli.hmac_secret_file.as_deref(),
        cli.hmac_secret_env.as_deref(),
    )?;
    let node_id = cli
        .node_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| read_hostname("edge-node"));

    let client = build_probe_http_client(cli.proxy_url.as_deref())?;
    let mut prev_cpu = read_proc_stat_cpu("cpu");
    let mut tailer = IncrementalLogTailer::new();
    let mut backoff = BackoffState::new(cli.interval_secs, cli.max_backoff_secs);

    info!(
        node_id = %node_id,
        role = %cli.role,
        interval_secs = cli.interval_secs,
        log_files = log_specs.len(),
        systemd_units = cli.systemd_units.len(),
        "cardo-probe started"
    );

    if cli.once {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let (_ok, sent_logs) = push_probe_cycle(
            &client,
            &hub_url,
            &node_id,
            &cli.role,
            &hmac_secret,
            &mut prev_cpu,
            &mut tailer,
            &log_specs,
            &cli.systemd_units,
            true,
        )
        .await?;
        info!(node_id = %node_id, sent_logs, "cardo-probe --once completed");
        return Ok(());
    }

    loop {
        let wait = match push_probe_cycle(
            &client,
            &hub_url,
            &node_id,
            &cli.role,
            &hmac_secret,
            &mut prev_cpu,
            &mut tailer,
            &log_specs,
            &cli.systemd_units,
            false,
        )
        .await
        {
            Ok((_, sent_logs)) => {
                if backoff.consecutive_failures() > 0 {
                    info!(node_id = %node_id, "reconnected to cardo hub");
                }
                if sent_logs > 0 {
                    info!(node_id = %node_id, sent_logs, "pushed redacted probe logs");
                }
                backoff.on_success()
            }
            Err(err) => {
                let d = backoff.on_failure();
                warn!(
                    node_id = %node_id,
                    error = %redact_text(&err.to_string()),
                    failures = backoff.consecutive_failures(),
                    next_retry_secs = d.as_secs(),
                    "probe push failed, backing off"
                );
                d
            }
        };

        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = shutdown_signal() => {
                info!("cardo-probe shutting down");
                break;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn probe_cli_schema_supports_runtime_and_self_update_flags() {
        Cli::command().debug_assert();

        let run = Cli::try_parse_from([
            "cardo-probe",
            "--hub-url",
            "http://127.0.0.1:18080",
            "--node-id",
            "edge-01",
            "--role",
            "relay",
            "--hmac-secret-file",
            "/etc/cardo/probe.key",
            "--interval-secs",
            "15",
            "--log-file",
            "sing-box:/var/log/sing-box.log",
            "--systemd-unit",
            "sing-box",
            "--proxy-url",
            "socks5h://127.0.0.1:7891",
            "--once",
        ])
        .expect("parse probe run args");
        assert!(run.once);
        assert_eq!(run.interval_secs, 15);
        assert_eq!(run.log_files.len(), 1);
        assert_eq!(run.systemd_units.len(), 1);

        let upd = Cli::try_parse_from([
            "cardo-probe",
            "self-update",
            "--check",
            "--proxy-url",
            "socks5h://127.0.0.1:7891",
            "--json",
        ])
        .expect("parse probe self-update");
        assert!(matches!(upd.command, Some(ProbeCommand::SelfUpdate(_))));
    }
}
