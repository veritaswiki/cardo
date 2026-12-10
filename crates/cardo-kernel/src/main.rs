//! Cardo unified personal network, ops & AI hub microkernel binary (`cardo`).

mod logging;

use anyhow::{Context, Result, bail};
use cardo_core::CARDO_VERSION;
use cardo_core::config::{CardoConfig, UpdateConfig};
use cardo_core::redact::{redact_json_value, redact_text};
use cardo_kernel::run_server;
use cardo_kernel::state::KernelState;
use cardo_kernel::updater::{
    PackReleaseParams, SelfUpdateOptions, current_platform, pack_signed_release,
    probe_local_daemon_health, run_self_update, verify_module_manifest_file,
};
use clap::{Args, Parser, Subcommand};
use logging::{StructuredLogEvent, elapsed_ms, emit_lifecycle_event, init_logging};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Cardo unified hub microkernel (Yang/Yin dual-plane runtime).
#[derive(Parser, Debug)]
#[command(name = "cardo", version = CARDO_VERSION, about)]
struct Cli {
    /// Path to declarative YAML config file
    #[arg(short, long, env = "CARDO_CONFIG")]
    config: Option<PathBuf>,

    /// Override server bind host (loopback or Tailnet/private IP only; 0.0.0.0 forbidden)
    #[arg(long, env = "CARDO_BIND_HOST")]
    host: Option<String>,

    /// Override server listen port
    #[arg(long, env = "CARDO_PORT")]
    port: Option<u16>,

    /// Collect one redacted live snapshot as JSON to stdout and exit
    #[arg(long, default_value_t = false)]
    snapshot_once: bool,

    #[command(subcommand)]
    command: Option<CardoCommand>,
}

#[derive(Subcommand, Debug)]
enum CardoCommand {
    /// Validate a Cardo declarative YAML config (zero-plaintext, bind-host & conflict checks)
    Validate(ValidateArgs),

    /// Idle-aware signed incremental self-updater (bsdiff40 + SHA-256 + Ed25519 + .bak rollback)
    #[command(disable_version_flag = true)]
    SelfUpdate(SelfUpdateArgs),

    /// Manage and cryptographically verify Bagua capability modules
    Module(ModuleCmd),

    /// Package signed release artifacts and verified bsdiff40 incremental deltas
    #[command(disable_version_flag = true)]
    PackRelease(PackReleaseArgs),
}

#[derive(Args, Debug)]
struct ValidateArgs {
    /// Path to Cardo YAML config file to validate
    #[arg(short, long)]
    config: PathBuf,

    /// Emit machine-readable JSON validation report
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Args, Debug)]
struct SelfUpdateArgs {
    /// Check formal release availability and IdleGate status without mutating binary
    #[arg(long, default_value_t = false, conflicts_with_all = ["apply", "rollback"])]
    check: bool,

    /// Download, cryptographically verify, stage, and atomically apply formal update
    #[arg(long, default_value_t = false, conflicts_with_all = ["check", "rollback"])]
    apply: bool,

    /// Restore the `.bak` binary saved prior to the last update
    #[arg(long, default_value_t = false, conflicts_with_all = ["check", "apply"])]
    rollback: bool,

    /// Optional Cardo config file supplying `update:` settings
    #[arg(short, long, env = "CARDO_CONFIG")]
    config: Option<PathBuf>,

    /// Pin to a specific stable SemVer release (e.g. 0.2.0 or v0.2.0)
    #[arg(long)]
    version: Option<String>,

    /// Override target binary path on disk (defaults to current executable)
    #[arg(long)]
    bin_path: Option<PathBuf>,

    /// Override GitHub repository (`owner/name`)
    #[arg(long, env = "CARDO_UPDATE_REPO")]
    repo: Option<String>,

    /// Override GitHub API base URL
    #[arg(long, env = "CARDO_UPDATE_API_BASE")]
    api_base: Option<String>,

    /// Override publisher Ed25519 public key (64 hex chars)
    #[arg(long, env = "CARDO_UPDATE_PUBKEY_HEX")]
    pubkey_hex: Option<String>,

    /// Override proxy URL (`socks5h://...` or `http://...`)
    #[arg(long, env = "CARDO_UPDATE_PROXY_URL")]
    proxy_url: Option<String>,

    /// Bypass IdleGate time window for manual operator-initiated updates
    #[arg(long, default_value_t = false)]
    force_idle: bool,

    /// Emit JSON outcome report
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Args, Debug)]
struct ModuleCmd {
    #[command(subcommand)]
    action: ModuleAction,
}

#[derive(Subcommand, Debug)]
enum ModuleAction {
    /// Strictly verify a module manifest's Ed25519 signature (and optional artifact SHA-256)
    Verify(ModuleVerifyArgs),
}

#[derive(Args, Debug)]
struct ModuleVerifyArgs {
    /// Path to module manifest file (JSON or YAML)
    #[arg(long)]
    manifest: PathBuf,

    /// Trusted publisher Ed25519 public key (64 hex chars)
    #[arg(long)]
    pubkey_hex: String,

    /// Optional module artifact file whose SHA-256 must match `manifest.sha256`
    #[arg(long)]
    artifact: Option<PathBuf>,

    /// Emit JSON verification output
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Args, Debug)]
struct PackReleaseArgs {
    /// Previous release binary path (optional; when supplied, generates verified bsdiff40 delta)
    #[arg(long)]
    old: Option<PathBuf>,

    /// New release binary path
    #[arg(long)]
    new: PathBuf,

    /// Output directory for release bundle (`release-manifest.json`, `SHA256SUMS`, binaries, deltas)
    #[arg(long)]
    out: PathBuf,

    /// Target stable SemVer release version (e.g. 0.2.0)
    #[arg(long)]
    version: String,

    /// Optional previous SemVer version recorded in delta metadata
    #[arg(long)]
    from_version: Option<String>,

    /// Component name inside manifest (e.g. cardo or cardo-probe)
    #[arg(long, default_value = "cardo")]
    component: String,

    /// Target platform identifier (defaults to current host platform)
    #[arg(long)]
    platform: Option<String>,

    /// Optional path to 32-byte raw or 64-hex Ed25519 signing seed file (ephemeral key generated if omitted)
    #[arg(long)]
    signing_key_file: Option<PathBuf>,

    /// Merge into an existing `release-manifest.json` in `--out` (for multi-platform CI releases)
    #[arg(long, default_value_t = false)]
    merge: bool,
}

fn load_config(path: Option<&PathBuf>) -> Result<CardoConfig> {
    match path {
        Some(p) => CardoConfig::load_from_file(p),
        None => {
            let cfg = CardoConfig::default();
            cfg.validate()?;
            Ok(cfg)
        }
    }
}

fn resolve_worker_threads() -> usize {
    if let Ok(raw) = std::env::var("CARDO_WORKER_THREADS")
        && let Ok(parsed) = raw.trim().parse::<usize>()
        && parsed >= 1
    {
        return parsed.clamp(1, 32);
    }
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(2)
        .clamp(2, 3)
}

fn build_bounded_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(resolve_worker_threads())
        .max_blocking_threads(3)
        .thread_keep_alive(Duration::from_secs(15))
        .thread_name("cardo-rt")
        .enable_all()
        .build()
        .context("failed building bounded Tokio runtime")
}

fn main() -> Result<()> {
    let _ = init_logging();

    let cli = Cli::parse();

    if let Some(cmd) = cli.command {
        return match cmd {
            CardoCommand::Validate(args) => handle_validate(args),
            CardoCommand::SelfUpdate(args) => {
                let rt = build_bounded_runtime()?;
                rt.block_on(handle_self_update(args))
            }
            CardoCommand::Module(m) => match m.action {
                ModuleAction::Verify(v) => handle_module_verify(v),
            },
            CardoCommand::PackRelease(args) => handle_pack_release(args),
        };
    }

    let startup_started = Instant::now();
    let mut cfg = match load_config(cli.config.as_ref()) {
        Ok(cfg) => cfg,
        Err(err) => {
            emit_lifecycle_event(&StructuredLogEvent::lifecycle(
                "error",
                "config_validation_failed",
                Some(elapsed_ms(startup_started)),
                Some("CONFIG_LOAD_FAILED"),
            ));
            return Err(err);
        }
    };
    if let Some(h) = cli.host {
        cfg.server.bind_host = h;
    }
    if let Some(p) = cli.port {
        cfg.server.port = p;
    }
    if let Err(err) = cfg.validate() {
        emit_lifecycle_event(&StructuredLogEvent::lifecycle(
            "error",
            "config_validation_failed",
            Some(elapsed_ms(startup_started)),
            Some("CONFIG_VALIDATION_FAILED"),
        ));
        return Err(err);
    }

    let rt = build_bounded_runtime()?;
    rt.block_on(async move {
        if cli.snapshot_once {
            let (state, _rx) = KernelState::initialize(cfg, cli.config)?;
            let (hub, network) = state.collect_snapshots_once().await;
            let loaded_rt = state.runtime.load();
            let ai_connect = loaded_rt.modules.ai_pipe().ai_connect_snapshot(
                loaded_rt.modules.control_mcp().recent_plans(),
                state.can_rollback(),
            );
            let mut out = serde_json::json!({
                "version": CARDO_VERSION,
                "hub": hub,
                "network": network,
                "ai_connect": ai_connect,
                "modules": loaded_rt.modules.status_views(),
            });
            redact_json_value(&mut out);
            println!("{}", serde_json::to_string_pretty(&out)?);
            return Ok(());
        }

        emit_lifecycle_event(&StructuredLogEvent::lifecycle(
            "info",
            "service_starting",
            Some(elapsed_ms(startup_started)),
            None,
        ));
        if let Err(err) = run_server(cfg, cli.config).await {
            emit_lifecycle_event(&StructuredLogEvent::lifecycle(
                "error",
                "service_start_failed",
                Some(elapsed_ms(startup_started)),
                Some("SERVER_RUNTIME_ERROR"),
            ));
            return Err(err);
        }
        Ok(())
    })
}

fn handle_validate(args: ValidateArgs) -> Result<()> {
    let started = Instant::now();
    let raw = match std::fs::read_to_string(&args.config) // ASYNC-SYNC-OK: sync CLI-only path
        .with_context(|| format!("failed reading config file {}", args.config.display()))
    {
        Ok(raw) => raw,
        Err(err) => {
            emit_lifecycle_event(&StructuredLogEvent::lifecycle(
                "error",
                "config_validation_failed",
                Some(elapsed_ms(started)),
                Some("CONFIG_READ_FAILED"),
            ));
            return Err(err);
        }
    };
    let cfg: CardoConfig =
        match serde_yaml::from_str(&raw).context("failed parsing YAML into CardoConfig") {
            Ok(cfg) => cfg,
            Err(err) => {
                emit_lifecycle_event(&StructuredLogEvent::lifecycle(
                    "error",
                    "config_validation_failed",
                    Some(elapsed_ms(started)),
                    Some("CONFIG_PARSE_FAILED"),
                ));
                return Err(err);
            }
        };
    let report = cfg.validate_report();
    let sha256 = cfg.canonical_sha256().unwrap_or_default();

    if args.json {
        let mut val = serde_json::json!({
            "valid": report.valid,
            "sha256": sha256,
            "errors": report.errors,
            "warnings": report.warnings,
            "endpoints_count": cfg.to_endpoints().len(),
            "policies_count": cfg.to_policies().len(),
        });
        redact_json_value(&mut val);
        println!("{}", serde_json::to_string_pretty(&val)?);
    } else if report.valid {
        println!(
            "OK: {} is valid (sha256={}, endpoints={}, policies={}, warnings={})",
            args.config.display(),
            sha256,
            cfg.to_endpoints().len(),
            cfg.to_policies().len(),
            report.warnings.len()
        );
        for w in &report.warnings {
            eprintln!("WARN: {}", redact_text(w));
        }
    } else {
        for e in &report.errors {
            eprintln!("ERROR: {}", redact_text(e));
        }
    }

    if !report.valid {
        emit_lifecycle_event(&StructuredLogEvent::lifecycle(
            "error",
            "config_validation_failed",
            Some(elapsed_ms(started)),
            Some("CONFIG_VALIDATION_FAILED"),
        ));
        bail!(
            "config validation failed with {} error(s)",
            report.errors.len()
        );
    }
    Ok(())
}

async fn handle_self_update(args: SelfUpdateArgs) -> Result<()> {
    let started = Instant::now();
    let (mut update_cfg, enforce_0600, local_server_addr) = match args.config.as_ref() {
        Some(path) => {
            let cfg = match CardoConfig::load_from_file(path) {
                Ok(cfg) => cfg,
                Err(err) => {
                    emit_lifecycle_event(&StructuredLogEvent::lifecycle(
                        "error",
                        "self_update_failed",
                        Some(elapsed_ms(started)),
                        Some("SELF_UPDATE_CONFIG_FAILED"),
                    ));
                    return Err(err);
                }
            };
            (
                cfg.update,
                cfg.vault.enforce_mode_0600,
                Some((cfg.server.bind_host, cfg.server.port)),
            )
        }
        None => (UpdateConfig::default(), true, None),
    };
    if let Some(repo) = args.repo {
        update_cfg.repo = repo;
    }
    if let Some(api_base) = args.api_base {
        update_cfg.api_base = api_base;
    }
    if let Some(pk) = args.pubkey_hex {
        update_cfg.publisher_pubkey_hex = Some(pk);
    }
    if let Some(proxy) = args.proxy_url {
        update_cfg.proxy_url = Some(proxy);
    }

    let github_token = update_cfg
        .github_token_ref
        .as_ref()
        .and_then(|sref| sref.resolve(enforce_0600).ok())
        .or_else(|| std::env::var("CARDO_GITHUB_TOKEN").ok())
        .or_else(|| std::env::var("GITHUB_TOKEN").ok());

    // Query running local daemon `/healthz` when `--config` is provided so `IdleGate`
    // reflects real-time `active_streams` and `idle_gate_ready` instead of optimistic defaults.
    let (active_streams, idle_for_secs, config_tx_active) = if !args.rollback
        && !args.force_idle
        && let Some((ref bind_host, port)) = local_server_addr
        && let Some(live) = probe_local_daemon_health(bind_host, port).await
    {
        if live.active_streams > 0 {
            (live.active_streams, 0, false)
        } else if !live.idle_gate_ready {
            // Live daemon reports not idle-ready (e.g., recent activity or active config tx).
            (0, 0, update_cfg.min_idle_secs == 0)
        } else {
            (0, u64::MAX, false)
        }
    } else {
        (0, u64::MAX, false)
    };

    let check_only = args.check || (!args.apply && !args.rollback);
    let outcome = match run_self_update(&SelfUpdateOptions {
        component: "cardo".to_string(),
        current_version: CARDO_VERSION.to_string(),
        config: update_cfg,
        target_version: args.version,
        check_only,
        rollback: args.rollback,
        bin_path: args.bin_path,
        force_idle: args.force_idle,
        active_streams,
        idle_for_secs,
        config_tx_active,
        github_token,
        verify_staged_binary: true,
    })
    .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            emit_lifecycle_event(&StructuredLogEvent::lifecycle(
                "error",
                "self_update_failed",
                Some(elapsed_ms(started)),
                Some("SELF_UPDATE_FAILED"),
            ));
            return Err(err);
        }
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        println!("{}", serde_json::to_string(&outcome)?);
    }
    Ok(())
}

fn handle_module_verify(args: ModuleVerifyArgs) -> Result<()> {
    let manifest =
        verify_module_manifest_file(&args.manifest, &args.pubkey_hex, args.artifact.as_deref())?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "verified": true,
                "module_id": manifest.id,
                "version": manifest.version,
                "slot": manifest.slot,
                "sha256": manifest.sha256,
                "capabilities": manifest.capabilities,
            }))?
        );
    } else {
        println!(
            "VERIFIED: {} v{} (slot={}, sha256={}, capabilities={})",
            manifest.id,
            manifest.version,
            manifest.slot.as_str(),
            manifest.sha256,
            manifest.capabilities.len()
        );
    }
    Ok(())
}

fn handle_pack_release(args: PackReleaseArgs) -> Result<()> {
    let platform = match args.platform {
        Some(p) => p,
        None => current_platform()?.to_string(),
    };
    let output = pack_signed_release(&PackReleaseParams {
        component: args.component,
        platform,
        version: args.version,
        from_version: args.from_version,
        old_bin: args.old,
        new_bin: args.new,
        out_dir: args.out,
        signing_key_file: args.signing_key_file,
        merge: args.merge,
    })?;
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_schema_supports_all_required_subcommands() {
        Cli::command().debug_assert();

        let val = Cli::try_parse_from(["cardo", "validate", "--config", "cardo.example.yaml"])
            .expect("parse validate");
        assert!(matches!(val.command, Some(CardoCommand::Validate(_))));

        let upd = Cli::try_parse_from([
            "cardo",
            "self-update",
            "--check",
            "--config",
            "cardo.example.yaml",
        ])
        .expect("parse self-update");
        assert!(matches!(upd.command, Some(CardoCommand::SelfUpdate(_))));

        let modv = Cli::try_parse_from([
            "cardo",
            "module",
            "verify",
            "--manifest",
            "manifest.json",
            "--pubkey-hex",
            "00",
        ])
        .expect("parse module verify");
        assert!(matches!(modv.command, Some(CardoCommand::Module(_))));

        let pack = Cli::try_parse_from([
            "cardo",
            "pack-release",
            "--old",
            "old.bin",
            "--new",
            "new.bin",
            "--out",
            "dist",
            "--version",
            "0.2.0",
        ])
        .expect("parse pack-release");
        assert!(matches!(pack.command, Some(CardoCommand::PackRelease(_))));
    }
}
