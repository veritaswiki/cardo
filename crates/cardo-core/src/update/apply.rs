//! Atomic staging, `.bak` backup/rollback, bounded downloads, and end-to-end
//! self-update orchestration with SHA-256 + Ed25519 verification.

use super::{
    IdleGateConfig, IdleGateDecision, IdleGateInput, MANIFEST_ASSET_NAME, MAX_BINARY_BYTES,
    MAX_MANIFEST_BYTES, ReleaseInfo, SignedReleaseManifest, apply_delta_to_staged_file,
    build_update_http_client, evaluate_idle_gate, is_loopback_host, parse_stable_semver,
    select_latest_stable_release,
};
use crate::crypto::{
    atomic_write_file_mode, constant_time_str_eq, sha256_file, sha256_hex, verify_ed25519_hex,
    verify_ed25519_pubkey_hex,
};
use crate::exec::run_cmd_with_allowlist;
use crate::redact::redact_text;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use url::Url;

pub fn backup_path_for(bin_path: &Path) -> Result<PathBuf> {
    let parent = bin_path.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "binary path '{}' has no parent directory",
            bin_path.display()
        )
    })?;
    let name = bin_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| {
            anyhow::anyhow!("binary path '{}' has invalid filename", bin_path.display())
        })?;
    Ok(parent.join(format!("{name}.bak")))
}

fn temp_sibling_for(target: &Path, label: &str) -> Result<PathBuf> {
    let parent = target
        .parent()
        .ok_or_else(|| anyhow::anyhow!("path '{}' has no parent directory", target.display()))?;
    let name = target
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("path '{}' has invalid filename", target.display()))?;
    Ok(parent.join(format!(
        ".{name}.{label}.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    )))
}

pub(super) fn write_staged_executable(dest: &Path, bytes: &[u8]) -> Result<()> {
    atomic_write_file_mode(dest, bytes, 0o700)
}

fn atomic_replace_from(src: &Path, dst: &Path) -> Result<()> {
    let bytes =
        std::fs::read(src) // ASYNC-SYNC-OK: sync helper for atomic binary staging/swap
            .with_context(|| format!("failed reading source binary {}", src.display()))?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(dst) // ASYNC-SYNC-OK: sync helper reading target permissions before swap
            .map(|m| (m.permissions().mode() & 0o777) | 0o700)
            .unwrap_or(0o755)
    };
    #[cfg(not(unix))]
    let mode = 0o755;
    atomic_write_file_mode(dst, &bytes, mode)
}

/// Atomically backs up `target_path` to `<target>.bak` and replaces `target_path`
/// with `staged_path`. Returns the backup path.
pub fn stage_and_swap_binary(staged_path: &Path, target_path: &Path) -> Result<PathBuf> {
    if !staged_path.exists() {
        bail!("staged binary '{}' does not exist", staged_path.display());
    }
    let bak_path = backup_path_for(target_path)?;
    if target_path.exists() {
        atomic_replace_from(target_path, &bak_path)?;
    }
    atomic_replace_from(staged_path, target_path)?;
    Ok(bak_path)
}

/// Atomically restores `<target>.bak` onto `target_path`.
pub fn rollback_from_bak(target_path: &Path) -> Result<PathBuf> {
    let bak_path = backup_path_for(target_path)?;
    if !bak_path.exists() {
        bail!("backup binary '{}' does not exist", bak_path.display());
    }
    atomic_replace_from(&bak_path, target_path)?;
    Ok(target_path.to_path_buf())
}

// ---------------------------------------------------------------------------
// Unified Component Self-Updater (Shared by `cardo` & `cardo-probe`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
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
    /// Executes `<staged> --version` before swapping onto `target_bin` (MUST be
    /// `true` in production; fails closed on ENOEXEC or non-zero exit).
    pub verify_staged_binary: bool,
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

/// Returns the canonical Cardo release platform string for the current build target.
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

/// Validates that an update API or asset URL uses HTTPS (or loopback HTTP for offline tests).
pub fn validate_update_url(url: &str) -> Result<()> {
    let safe_url = redact_text(url);
    let parsed =
        Url::parse(url.trim()).with_context(|| format!("invalid update URL '{safe_url}'"))?;
    match parsed.scheme() {
        "https" => {
            if parsed.host_str().is_some() {
                Ok(())
            } else {
                bail!("update URL '{safe_url}' must specify a host")
            }
        }
        "http" => {
            if parsed.host_str().is_some_and(is_loopback_host) {
                Ok(())
            } else {
                bail!("refusing insecure non-loopback HTTP update URL '{safe_url}'")
            }
        }
        other => bail!("unsupported update URL scheme '{other}'"),
    }
}

/// Downloads a payload bounded to `max_bytes` from a validated update URL, redacting
/// credentials/tokens from URLs in any error output.
pub async fn download_bounded(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    validate_update_url(url)?;
    let safe_url = redact_text(url);
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("failed downloading {safe_url}: {}", e.without_url()))?
        .error_for_status()
        .map_err(|e| anyhow::anyhow!("HTTP error downloading {safe_url}: {}", e.without_url()))?;
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        anyhow::anyhow!(
            "failed reading response chunk from {safe_url}: {}",
            e.without_url()
        )
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            bail!("downloaded payload from {safe_url} exceeded {max_bytes} bytes limit");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn resolve_target_bin(explicit: Option<&Path>) -> Result<PathBuf> {
    let raw = match explicit {
        Some(p) => p.to_path_buf(),
        None => std::env::current_exe().context("failed resolving current executable path")?,
    };
    if raw.is_absolute() {
        Ok(raw)
    } else {
        Ok(std::env::current_dir()?.join(raw))
    }
}

struct StagedCleanupGuard(PathBuf);

impl Drop for StagedCleanupGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0); // ASYNC-SYNC-OK: synchronous Drop cleanup of staged temp file
    }
}

/// Runs idle-aware, Ed25519 + SHA-256 verified incremental self-update for any Cardo
/// component (`cardo` or `cardo-probe`) using same-filesystem sibling staging files.
pub async fn run_component_self_update(opts: &ComponentUpdateOptions) -> Result<SelfUpdateOutcome> {
    let target_bin = resolve_target_bin(opts.bin_path.as_deref())?;

    if opts.rollback {
        let restored = rollback_from_bak(&target_bin)?;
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

    let releases_url = format!(
        "{}/repos/{}/releases?per_page=30",
        opts.api_base.trim_end_matches('/'),
        opts.repo.trim()
    );
    validate_update_url(&releases_url)?;

    let mut req = client
        .get(&releases_url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(ref tok) = opts.github_token
        && !tok.trim().is_empty()
    {
        req = req.bearer_auth(tok.trim());
    }
    let releases: Vec<ReleaseInfo> = req
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("failed querying releases endpoint: {}", e.without_url()))?
        .error_for_status()
        .map_err(|e| anyhow::anyhow!("releases endpoint returned error: {}", e.without_url()))?
        .json()
        .await
        .map_err(|e| anyhow::anyhow!("failed parsing releases JSON: {}", e.without_url()))?;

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

    let cur_sha = sha256_file(&target_bin).ok().map(|(h, _)| h);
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
        if constant_time_str_eq(&patch_sha, &delta.patch_sha256.to_ascii_lowercase())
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

    let backup_path = stage_and_swap_binary(&staged_path, &target_bin)?;
    Ok(SelfUpdateOutcome::Updated {
        from_version: current_ver.to_string(),
        to_version: target_ver.to_string(),
        transfer_mode: applied_via.to_string(),
        binary_path: target_bin,
        backup_path,
    })
}
