use anyhow::{Result, anyhow, bail};
use cardo_core::CARDO_VERSION;
use cardo_core::telemetry::is_valid_unit_name;
use cardo_core::update::{ComponentUpdateOptions, IdleGateConfig};
use cardo_probe::LogFileSpec;
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "cardo-probe", version = CARDO_VERSION, about = "Ultra-lightweight edge telemetry & redacted log probe for Cardo (< 8 MiB RSS).")]
pub(crate) struct Cli {
    #[arg(long, env = "CARDO_HUB_URL")]
    pub(crate) hub_url: Option<String>,
    #[arg(long, env = "CARDO_NODE_ID")]
    pub(crate) node_id: Option<String>,
    #[arg(long, env = "CARDO_NODE_ROLE", default_value = "edge")]
    pub(crate) role: String,
    #[arg(long, env = "CARDO_PROBE_HMAC_SECRET_FILE")]
    pub(crate) hmac_secret_file: Option<PathBuf>,
    #[arg(long, env = "CARDO_PROBE_HMAC_SECRET_ENV")]
    pub(crate) hmac_secret_env: Option<String>,
    #[arg(long, env = "CARDO_INTERVAL_SECS", default_value_t = 15)]
    pub(crate) interval_secs: u64,
    #[arg(long, env = "CARDO_MAX_BACKOFF_SECS", default_value_t = 300)]
    pub(crate) max_backoff_secs: u64,
    #[arg(long = "log-file")]
    pub(crate) log_files: Vec<String>,
    #[arg(long = "systemd-unit")]
    pub(crate) systemd_units: Vec<String>,
    #[arg(long, env = "CARDO_PROXY_URL")]
    pub(crate) proxy_url: Option<String>,
    #[arg(long, default_value_t = false)]
    pub(crate) once: bool,
    #[command(subcommand)]
    pub(crate) command: Option<ProbeCommand>,
}

#[derive(Subcommand, Debug)]
pub(crate) enum ProbeCommand {
    #[command(
        disable_version_flag = true,
        about = "Idle-aware signed incremental self-update"
    )]
    SelfUpdate(SelfUpdateArgs),
}

#[derive(Args, Debug)]
pub(crate) struct SelfUpdateArgs {
    #[arg(long, default_value_t = false, conflicts_with_all = ["apply", "rollback"])]
    pub(crate) check: bool,
    #[arg(long, default_value_t = false, conflicts_with_all = ["check", "rollback"])]
    pub(crate) apply: bool,
    #[arg(long, default_value_t = false, conflicts_with_all = ["check", "apply"])]
    pub(crate) rollback: bool,
    #[arg(long, env = "CARDO_UPDATE_REPO", default_value = "example-org/cardo")]
    pub(crate) repo: String,
    #[arg(
        long,
        env = "CARDO_UPDATE_API_BASE",
        default_value = "https://api.github.com"
    )]
    pub(crate) api_base: String,
    #[arg(long, env = "CARDO_PROXY_URL")]
    pub(crate) proxy_url: Option<String>,
    #[arg(long, env = "CARDO_UPDATE_PUBKEY_HEX")]
    pub(crate) pubkey_hex: Option<String>,
    #[arg(long)]
    pub(crate) version: Option<String>,
    #[arg(long)]
    pub(crate) bin_path: Option<PathBuf>,
    #[arg(long, default_value = "03:00")]
    pub(crate) window_start: String,
    #[arg(long, default_value = "05:00")]
    pub(crate) window_end: String,
    #[arg(long, default_value_t = 120)]
    pub(crate) min_idle_secs: u64,
    #[arg(long, default_value_t = false)]
    pub(crate) force_idle: bool,
    #[arg(long, default_value_t = false)]
    pub(crate) json: bool,
}

pub(crate) struct ProbeTargets {
    pub(crate) hub_url: String,
    pub(crate) node_id: String,
    pub(crate) log_specs: Vec<LogFileSpec>,
}

pub(crate) fn validate_probe_targets(cli: &Cli, fallback_hostname: &str) -> Result<ProbeTargets> {
    let hub_url = cli
        .hub_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("missing required --hub-url <URL> or CARDO_HUB_URL"))?
        .to_owned();
    if let Some(unit) = cli.systemd_units.iter().find(|u| !is_valid_unit_name(u)) {
        bail!("invalid --systemd-unit name '{unit}'");
    }
    let log_specs = cli
        .log_files
        .iter()
        .map(|raw| LogFileSpec::parse(raw))
        .collect::<Result<Vec<_>>>()?;
    let node_id = cli
        .node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_hostname)
        .to_owned();
    Ok(ProbeTargets {
        hub_url,
        node_id,
        log_specs,
    })
}

pub(crate) fn build_self_update_options(
    args: SelfUpdateArgs,
    github_token: Option<String>,
) -> ComponentUpdateOptions {
    let check_only = args.check || (!args.apply && !args.rollback);
    ComponentUpdateOptions {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse_self_update(extra: &[&str]) -> SelfUpdateArgs {
        let mut argv = vec!["cardo-probe", "self-update"];
        argv.extend_from_slice(extra);
        match Cli::try_parse_from(argv)
            .expect("parse self-update")
            .command
        {
            Some(ProbeCommand::SelfUpdate(args)) => args,
            None => panic!("expected SelfUpdate subcommand"),
        }
    }

    fn base_run_cli() -> Cli {
        Cli::try_parse_from(["cardo-probe", "--hub-url", "http://127.0.0.1:8080"])
            .expect("parse base probe cli")
    }

    #[test]
    fn probe_cli_schema_supports_runtime_and_self_update_flags() {
        Cli::command().debug_assert();
        let run = Cli::try_parse_from([
            "cardo-probe",
            "--hub-url",
            "http://127.0.0.1:8080",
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
            "socks5h://127.0.0.1:1080",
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
            "socks5h://127.0.0.1:1080",
            "--json",
        ])
        .expect("parse probe self-update");
        assert!(matches!(upd.command, Some(ProbeCommand::SelfUpdate(_))));
    }

    #[test]
    fn self_update_mutually_exclusive_mode_flags_are_rejected() {
        for combo in [
            &["--check", "--apply"][..],
            &["--apply", "--rollback"][..],
            &["--check", "--rollback"][..],
            &["--check", "--apply", "--rollback"][..],
        ] {
            let mut argv = vec!["cardo-probe", "self-update"];
            argv.extend_from_slice(combo);
            assert!(
                Cli::try_parse_from(argv).is_err(),
                "expected conflict for {combo:?}"
            );
        }
    }

    #[test]
    fn build_self_update_options_maps_modes_and_invariants() {
        let default_opts = build_self_update_options(parse_self_update(&[]), None);
        assert_eq!(default_opts.component, "cardo-probe");
        assert_eq!(default_opts.current_version, CARDO_VERSION);
        assert!(default_opts.check_only);
        assert!(!default_opts.rollback);
        assert_eq!(
            default_opts.idle_for_secs,
            default_opts.idle_gate.min_idle_secs
        );
        assert!(default_opts.verify_staged_binary);

        let apply_opts = build_self_update_options(
            parse_self_update(&[
                "--apply",
                "--min-idle-secs",
                "240",
                "--force-idle",
                "--version",
                "1.2.3",
            ]),
            Some("tok".to_string()),
        );
        assert!(!apply_opts.check_only);
        assert!(!apply_opts.rollback);
        assert!(apply_opts.force_idle);
        assert_eq!(apply_opts.idle_for_secs, 240);
        assert_eq!(apply_opts.target_version.as_deref(), Some("1.2.3"));
        assert_eq!(apply_opts.github_token.as_deref(), Some("tok"));

        let rb_opts = build_self_update_options(parse_self_update(&["--rollback"]), None);
        assert!(!rb_opts.check_only);
        assert!(rb_opts.rollback);
    }

    #[test]
    fn validate_probe_targets_rejects_invalid_inputs_and_trims() {
        let mut missing = base_run_cli();
        missing.hub_url = None;
        assert!(validate_probe_targets(&missing, "edge-node").is_err());

        let mut blank = base_run_cli();
        blank.hub_url = Some("   \t  ".to_string());
        assert!(validate_probe_targets(&blank, "edge-node").is_err());

        for bad_unit in ["", ";rm -rf", "../evil", "bad unit"] {
            let mut cli = base_run_cli();
            cli.systemd_units = vec![bad_unit.to_string()];
            assert!(validate_probe_targets(&cli, "edge-node").is_err());
        }

        for bad_log in ["", "   \t "] {
            let mut cli = base_run_cli();
            cli.log_files = vec![bad_log.to_string()];
            assert!(validate_probe_targets(&cli, "edge-node").is_err());
        }

        let mut valid = base_run_cli();
        valid.hub_url = Some("  http://127.0.0.1:8080  ".to_string());
        valid.node_id = Some("  edge-01  ".to_string());
        valid.log_files = vec!["sing-box:/var/log/sing-box.log".to_string()];
        valid.systemd_units = vec!["sing-box".to_string()];
        let targets = validate_probe_targets(&valid, "fallback-host").expect("valid config");
        assert_eq!(targets.hub_url, "http://127.0.0.1:8080");
        assert_eq!(targets.node_id, "edge-01");
        assert_eq!(targets.log_specs.len(), 1);

        for empty_node_id in [None, Some(String::new()), Some("  ".to_string())] {
            let mut fallback = base_run_cli();
            fallback.node_id = empty_node_id;
            let t = validate_probe_targets(&fallback, "fallback-host").expect("fallback");
            assert_eq!(t.node_id, "fallback-host");
        }
    }
}
