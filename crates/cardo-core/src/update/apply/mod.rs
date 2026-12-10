mod fs;
mod net;
#[cfg(test)]
mod tests;

pub(super) use fs::write_staged_executable;
pub use fs::{backup_path_for, rollback_from_bak, stage_and_swap_binary};
pub use net::{download_bounded, validate_update_url};

use self::fs::{StagedCleanupGuard, resolve_target_bin, temp_sibling_for};
use self::net::fetch_releases_json;
use super::{
    IdleGateConfig, IdleGateDecision, IdleGateInput, MANIFEST_ASSET_NAME, MAX_BINARY_BYTES,
    MAX_MANIFEST_BYTES, SignedReleaseManifest, apply_delta_to_staged_file,
    build_update_http_client, evaluate_idle_gate, parse_stable_semver,
    select_latest_stable_release,
};
use crate::crypto::{
    constant_time_str_eq, sha256_file, sha256_hex, verify_ed25519_hex, verify_ed25519_pubkey_hex,
};
use crate::exec::run_cmd_with_allowlist;
use crate::redact::redact_text;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;

#[derive(Clone)]
pub struct ComponentUpdateOptions {
    pub component: String,
    pub current_version: String,
    pub repo: String,
    pub api_base: String,
    pub publisher_pubkey_hex: Option<String>,
    pub proxy_url: Option<String>,
    pub idle_gate: IdleGateConfig,
    pub target_version: Option<String>,
    pub check_only: bool,
    pub rollback: bool,
    pub bin_path: Option<PathBuf>,
    pub force_idle: bool,
    pub active_streams: usize,
    pub idle_for_secs: u64,
    pub config_tx_active: bool,
    pub github_token: Option<String>,
    pub verify_staged_binary: bool,
}

impl fmt::Debug for ComponentUpdateOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComponentUpdateOptions")
            .field("component", &self.component)
            .field("current_version", &self.current_version)
            .field("repo", &self.repo)
            .field("api_base", &self.api_base)
            .field("publisher_pubkey_hex", &self.publisher_pubkey_hex)
            .field("proxy_url", &self.proxy_url.as_deref().map(redact_text))
            .field("idle_gate", &self.idle_gate)
            .field("target_version", &self.target_version)
            .field("check_only", &self.check_only)
            .field("rollback", &self.rollback)
            .field("bin_path", &self.bin_path)
            .field("force_idle", &self.force_idle)
            .field("active_streams", &self.active_streams)
            .field("idle_for_secs", &self.idle_for_secs)
            .field("config_tx_active", &self.config_tx_active)
            .field(
                "github_token",
                &self.github_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("verify_staged_binary", &self.verify_staged_binary)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SelfUpdateOutcome {
    UpToDate {
        current_version: String,
        latest_version: String,
    },
    Available {
        current_version: String,
        target_version: String,
        transfer_mode: String,
        idle_gate_allowed: bool,
        defer_reasons: Vec<String>,
    },
    Deferred {
        current_version: String,
        target_version: String,
        defer_reasons: Vec<String>,
    },
    Updated {
        from_version: String,
        to_version: String,
        transfer_mode: String,
        binary_path: PathBuf,
        backup_path: PathBuf,
    },
    RolledBack {
        binary_path: PathBuf,
    },
}

pub fn current_platform() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("linux-x86_64"),
        ("linux", "aarch64") => Ok("linux-aarch64"),
        ("android", "aarch64") => Ok("android-aarch64"),
        ("macos", "aarch64") => Ok("darwin-aarch64"),
        ("macos", "x86_64") => Ok("darwin-x86_64"),
        (os, arch) => bail!("unsupported platform '{os}-{arch}'"),
    }
}

pub async fn run_component_self_update(opts: &ComponentUpdateOptions) -> Result<SelfUpdateOutcome> {
    let target_bin = resolve_target_bin(opts.bin_path.as_deref())?;

    if opts.rollback {
        let target_for_rollback = target_bin.clone();
        let restored = tokio::task::spawn_blocking(move || rollback_from_bak(&target_for_rollback))
            .await
            .context("rollback task failed")??;
        return Ok(SelfUpdateOutcome::RolledBack {
            binary_path: restored,
        });
    }

    let current_ver = parse_stable_semver(&opts.current_version)?;
    let platform = current_platform()?;
    let client = build_update_http_client(
        &format!("{}/{}", opts.component, opts.current_version),
        opts.proxy_url.as_deref(),
    )?;

    let releases = fetch_releases_json(
        &client,
        &opts.api_base,
        &opts.repo,
        opts.github_token.as_deref(),
    )
    .await?;

    let (release, target_ver) =
        select_latest_stable_release(&releases, opts.target_version.as_deref())?;
    if target_ver <= current_ver && opts.target_version.is_none() {
        return Ok(SelfUpdateOutcome::UpToDate {
            current_version: current_ver.to_string(),
            latest_version: target_ver.to_string(),
        });
    }

    let manifest_asset = release
        .assets
        .iter()
        .find(|a| a.name == MANIFEST_ASSET_NAME)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "release {} missing {}",
                release.tag_name,
                MANIFEST_ASSET_NAME
            )
        })?;
    let manifest_bytes = download_bounded(
        &client,
        &manifest_asset.browser_download_url,
        MAX_MANIFEST_BYTES,
    )
    .await?;
    let manifest: SignedReleaseManifest =
        serde_json::from_slice(&manifest_bytes).context("failed parsing release-manifest.json")?;
    let manifest_ver = parse_stable_semver(&manifest.version)?;
    if manifest_ver != target_ver {
        bail!(
            "manifest version '{}' does not match release version '{}'",
            manifest.version,
            target_ver
        );
    }

    let artifact = manifest
        .artifacts
        .iter()
        .find(|a| a.component == opts.component && a.platform == platform)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "manifest {} has no artifact for {}/{platform}",
                manifest.version,
                opts.component
            )
        })?;

    let target_for_hash = target_bin.clone();
    let cur_sha = tokio::task::spawn_blocking(move || sha256_file(&target_for_hash))
        .await
        .ok()
        .and_then(Result::ok)
        .map(|(h, _)| h);
    let matching_delta = cur_sha.as_deref().and_then(|sha| {
        manifest.deltas.iter().find(|d| {
            d.component == opts.component
                && d.platform == platform
                && d.from_sha256.eq_ignore_ascii_case(sha)
        })
    });
    let transfer_mode = if matching_delta.is_some() {
        "delta"
    } else {
        "full"
    };

    let gate = evaluate_idle_gate(
        &opts.idle_gate,
        &IdleGateInput {
            active_streams: opts.active_streams,
            idle_for_secs: opts.idle_for_secs,
            config_tx_active: opts.config_tx_active,
            now_hhmm: Utc::now().format("%H:%M").to_string(),
        },
    );
    let (idle_gate_allowed, defer_reasons) = match gate {
        Ok(IdleGateDecision::Allowed) => (true, Vec::new()),
        Ok(IdleGateDecision::Deferred { reasons }) => (false, reasons),
        Err(err) => (false, vec![format!("idle_gate_error: {err}")]),
    };

    if opts.check_only {
        return Ok(SelfUpdateOutcome::Available {
            current_version: current_ver.to_string(),
            target_version: target_ver.to_string(),
            transfer_mode: transfer_mode.to_string(),
            idle_gate_allowed,
            defer_reasons,
        });
    }

    if !opts.force_idle && !idle_gate_allowed {
        return Ok(SelfUpdateOutcome::Deferred {
            current_version: current_ver.to_string(),
            target_version: target_ver.to_string(),
            defer_reasons,
        });
    }

    let pubkey_hex = opts
        .publisher_pubkey_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("publisher_pubkey_hex is required to verify signed updates")
        })?;
    verify_ed25519_pubkey_hex(pubkey_hex)?;

    let staged_path = temp_sibling_for(&target_bin, "staged")?;
    let _cleanup = StagedCleanupGuard(staged_path.clone());

    let mut applied_via = "full";
    if let Some(delta) = matching_delta
        && let Some(delta_asset) = release.assets.iter().find(|a| a.name == delta.asset_name)
    {
        let old_bytes = tokio::fs::read(&target_bin)
            .await
            .with_context(|| format!("failed reading current binary {}", target_bin.display()))?;
        let delta_bytes = download_bounded(
            &client,
            &delta_asset.browser_download_url,
            MAX_BINARY_BYTES as usize,
        )
        .await?;
        let patch_sha = sha256_hex(&delta_bytes);
        if delta_bytes.len() as u64 == delta.patch_size
            && constant_time_str_eq(&patch_sha, &delta.patch_sha256.to_ascii_lowercase())
            && apply_delta_to_staged_file(
                &old_bytes,
                &delta_bytes,
                &staged_path,
                delta.to_size,
                &delta.to_sha256,
                pubkey_hex,
                &delta.to_ed25519_sig,
                Some(&delta.patch_ed25519_sig),
            )
            .is_ok()
        {
            applied_via = "delta";
        }
    }

    if !staged_path.exists() {
        let full_asset = release
            .assets
            .iter()
            .find(|a| a.name == artifact.asset_name)
            .ok_or_else(|| anyhow::anyhow!("release missing asset {}", artifact.asset_name))?;
        let full_bytes = download_bounded(
            &client,
            &full_asset.browser_download_url,
            MAX_BINARY_BYTES as usize,
        )
        .await?;
        if full_bytes.len() as u64 != artifact.size {
            bail!(
                "downloaded binary size mismatch: expected {}, got {}",
                artifact.size,
                full_bytes.len()
            );
        }
        let actual_sha = sha256_hex(&full_bytes);
        if !constant_time_str_eq(&actual_sha, &artifact.sha256.to_ascii_lowercase()) {
            bail!(
                "downloaded binary sha256 mismatch: expected {}, got {}",
                artifact.sha256,
                actual_sha
            );
        }
        verify_ed25519_hex(pubkey_hex, &full_bytes, &artifact.ed25519_sig)
            .context("full binary Ed25519 signature verification failed")?;

        write_staged_executable(&staged_path, &full_bytes)?;
        applied_via = if matching_delta.is_some() {
            "fallback_full"
        } else {
            "full"
        };
    }

    if opts.verify_staged_binary {
        let staged_str = staged_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("staged binary path is not valid UTF-8"))?;
        let out = run_cmd_with_allowlist(staged_str, &["--version"], None, 5, &[staged_str])
            .await
            .context("staged binary --version self-check failed to execute")?;
        if out.status_code != 0 {
            bail!(
                "staged binary --version check exited with status {}",
                out.status_code
            );
        }
    }

    let staged_for_swap = staged_path.clone();
    let target_for_swap = target_bin.clone();
    let backup_path = tokio::task::spawn_blocking(move || {
        stage_and_swap_binary(&staged_for_swap, &target_for_swap)
    })
    .await
    .context("binary swap task failed")??;
    Ok(SelfUpdateOutcome::Updated {
        from_version: current_ver.to_string(),
        to_version: target_ver.to_string(),
        transfer_mode: applied_via.to_string(),
        binary_path: target_bin,
        backup_path,
    })
}
