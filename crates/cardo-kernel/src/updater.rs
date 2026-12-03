//! Idle-aware incremental self-updater, release packer, and Ed25519 manifest
//! verifier for `cardo` CLI and Yin-plane status reporting.

use anyhow::{Context, Result, bail};
use cardo_core::CARDO_VERSION;
use cardo_core::config::UpdateConfig;
use cardo_core::crypto::{constant_time_str_eq, sha256_file, sha256_hex};
use cardo_core::exec::run_cmd_with_allowlist;
use cardo_core::model::UpdateStatusView;
use cardo_core::module::{
    ModuleManifest, generate_ed25519_keypair, sign_ed25519_hex, verify_ed25519_hex,
    verify_ed25519_pubkey_hex,
};
use cardo_core::update::{
    IdleGateConfig, IdleGateDecision, IdleGateInput, MAX_BINARY_BYTES, ReleaseInfo,
    SignedReleaseArtifact, SignedReleaseDelta, SignedReleaseManifest, apply_delta,
    apply_delta_to_staged_file, backup_path_for, build_update_http_client, create_delta,
    evaluate_idle_gate, parse_stable_semver, rollback_from_bak, select_latest_stable_release,
    stage_and_swap_binary,
};
use cardo_modules::ModuleRegistry;
use chrono::Utc;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use url::Url;

pub const MANIFEST_ASSET_NAME: &str = "release-manifest.json";
pub const SHA256SUMS_ASSET_NAME: &str = "SHA256SUMS";
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct PackReleaseParams {
    pub component: String,
    pub platform: String,
    pub version: String,
    pub from_version: Option<String>,
    pub old_bin: Option<PathBuf>,
    pub new_bin: PathBuf,
    pub out_dir: PathBuf,
    pub signing_key_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PackReleaseOutput {
    pub manifest: SignedReleaseManifest,
    pub pubkey_hex: String,
    pub out_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct SelfUpdateOptions {
    pub component: String,
    pub current_version: String,
    pub config: UpdateConfig,
    pub target_version: Option<String>,
    pub check_only: bool,
    pub rollback: bool,
    pub bin_path: Option<PathBuf>,
    pub force_idle: bool,
    pub active_streams: usize,
    pub idle_for_secs: u64,
    pub config_tx_active: bool,
    pub github_token: Option<String>,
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
        ("macos", "aarch64") => Ok("darwin-aarch64"),
        ("macos", "x86_64") => Ok("darwin-x86_64"),
        (os, arch) => bail!("unsupported platform '{os}-{arch}'"),
    }
}

pub fn evaluate_current_idle_gate(
    cfg: &UpdateConfig,
    active_streams: usize,
    idle_for_secs: u64,
    config_tx_active: bool,
) -> (bool, Vec<String>) {
    let gate_cfg = IdleGateConfig {
        window_start_hhmm: cfg.idle_window_start.clone(),
        window_end_hhmm: cfg.idle_window_end.clone(),
        min_idle_secs: cfg.min_idle_secs,
    };
    let now_hhmm = Utc::now().format("%H:%M").to_string();
    let input = IdleGateInput {
        active_streams,
        idle_for_secs,
        config_tx_active,
        now_hhmm,
    };
    match evaluate_idle_gate(&gate_cfg, &input) {
        Ok(IdleGateDecision::Allowed) => (true, Vec::new()),
        Ok(IdleGateDecision::Deferred { reasons }) => (false, reasons),
        Err(err) => (false, vec![format!("idle_gate_error: {err}")]),
    }
}

pub fn build_update_status_view(
    cfg: &UpdateConfig,
    active_streams: usize,
    idle_for_secs: u64,
    config_tx_active: bool,
    latest_version: Option<String>,
    last_checked_at: Option<chrono::DateTime<Utc>>,
) -> UpdateStatusView {
    let (idle_gate_allowed, defer_reasons) =
        evaluate_current_idle_gate(cfg, active_streams, idle_for_secs, config_tx_active);
    let update_available = latest_version
        .as_deref()
        .and_then(|v| parse_stable_semver(v).ok())
        .zip(parse_stable_semver(CARDO_VERSION).ok())
        .is_some_and(|(latest, cur)| latest > cur);

    let backup_available = std::env::current_exe()
        .ok()
        .and_then(|exe| backup_path_for(&exe).ok())
        .is_some_and(|bak| bak.exists());

    let state = if !cfg.enabled {
        "disabled"
    } else if update_available && !idle_gate_allowed {
        "deferred_waiting_idle"
    } else if update_available {
        "update_ready"
    } else {
        "idle"
    };

    UpdateStatusView {
        current_version: CARDO_VERSION.to_string(),
        latest_version,
        update_available,
        state: state.to_string(),
        idle_gate_allowed,
        defer_reasons,
        last_checked_at,
        backup_available,
    }
}

fn load_or_generate_signing_key(path: Option<&Path>) -> Result<(SigningKey, String)> {
    let Some(key_path) = path else {
        return Ok(generate_ed25519_keypair());
    };
    let raw = std::fs::read(key_path)
        .with_context(|| format!("failed reading signing key file {}", key_path.display()))?;
    let seed: [u8; 32] = if raw.len() == 32 {
        raw.try_into()
            .map_err(|_| anyhow::anyhow!("invalid 32-byte signing key"))?
    } else {
        let text = String::from_utf8(raw).context("signing key must be 32 raw bytes or hex")?;
        let decoded = hex::decode(text.trim()).context("invalid hex in signing key file")?;
        decoded
            .try_into()
            .map_err(|_| anyhow::anyhow!("signing key hex must decode to exactly 32 bytes"))?
    };
    let sk = SigningKey::from_bytes(&seed);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    Ok((sk, pk_hex))
}

/// Packages a signed Cardo release bundle with optional `qbsdiff` (`bsdiff40`)
/// incremental delta, SHA-256 + Ed25519 signatures, and roundtrip self-verification.
pub fn pack_signed_release(params: &PackReleaseParams) -> Result<PackReleaseOutput> {
    let target_ver = parse_stable_semver(&params.version)?;
    let (signing_key, pubkey_hex) =
        load_or_generate_signing_key(params.signing_key_file.as_deref())?;

    std::fs::create_dir_all(&params.out_dir).with_context(|| {
        format!(
            "failed creating output directory {}",
            params.out_dir.display()
        )
    })?;

    let new_bytes = std::fs::read(&params.new_bin)
        .with_context(|| format!("failed reading new binary {}", params.new_bin.display()))?;
    if new_bytes.is_empty() || new_bytes.len() as u64 > MAX_BINARY_BYTES {
        bail!(
            "new binary size {} out of bounds (1..={MAX_BINARY_BYTES})",
            new_bytes.len()
        );
    }

    let asset_name = format!("{}-{}", params.component, params.platform);
    let out_bin = params.out_dir.join(&asset_name);
    std::fs::write(&out_bin, &new_bytes)
        .with_context(|| format!("failed writing {}", out_bin.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&out_bin, std::fs::Permissions::from_mode(0o755));
    }

    let to_sha256 = sha256_hex(&new_bytes);
    let to_size = new_bytes.len() as u64;
    let to_ed25519_sig = sign_ed25519_hex(&signing_key, &new_bytes);

    let mut checksum_rows = vec![(to_sha256.clone(), asset_name.clone())];
    let artifacts = vec![SignedReleaseArtifact {
        component: params.component.clone(),
        platform: params.platform.clone(),
        asset_name: asset_name.clone(),
        size: to_size,
        sha256: to_sha256.clone(),
        ed25519_sig: to_ed25519_sig.clone(),
    }];

    let mut deltas = Vec::new();
    if let Some(ref old_path) = params.old_bin {
        let old_bytes = std::fs::read(old_path)
            .with_context(|| format!("failed reading old binary {}", old_path.display()))?;
        let from_sha256 = sha256_hex(&old_bytes);
        if from_sha256 != to_sha256 {
            let patch_bytes = create_delta(&old_bytes, &new_bytes)?;
            let patch_sha256 = sha256_hex(&patch_bytes);
            let patch_size = patch_bytes.len() as u64;
            let patch_ed25519_sig = sign_ed25519_hex(&signing_key, &patch_bytes);

            // Mandatory roundtrip cryptographic self-check before emitting manifest.
            let verified = apply_delta(
                &old_bytes,
                &patch_bytes,
                &to_sha256,
                &pubkey_hex,
                &to_ed25519_sig,
                Some(&patch_ed25519_sig),
            )
            .context("delta roundtrip self-verification failed")?;
            if verified.len() as u64 != to_size {
                bail!("delta roundtrip length mismatch");
            }

            let delta_name = format!("{}-{}.delta", params.component, params.platform);
            let delta_path = params.out_dir.join(&delta_name);
            std::fs::write(&delta_path, &patch_bytes)
                .with_context(|| format!("failed writing delta {}", delta_path.display()))?;
            checksum_rows.push((patch_sha256.clone(), delta_name.clone()));

            let from_version = params
                .from_version
                .clone()
                .unwrap_or_else(|| "0.0.0".to_string());
            deltas.push(SignedReleaseDelta {
                component: params.component.clone(),
                platform: params.platform.clone(),
                asset_name: delta_name,
                from_version,
                from_sha256,
                patch_size,
                patch_sha256,
                patch_ed25519_sig,
                to_size,
                to_sha256: to_sha256.clone(),
                to_ed25519_sig: to_ed25519_sig.clone(),
            });
        }
    }

    let manifest = SignedReleaseManifest {
        schema_version: 1,
        version: target_ver.to_string(),
        tag: format!("v{target_ver}"),
        published_at: Utc::now(),
        artifacts,
        deltas,
    };

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let manifest_sha = sha256_hex(&manifest_bytes);
    std::fs::write(params.out_dir.join(MANIFEST_ASSET_NAME), &manifest_bytes)
        .context("failed writing release-manifest.json")?;
    checksum_rows.push((manifest_sha, MANIFEST_ASSET_NAME.to_string()));

    let mut sums = String::new();
    for (hash, name) in &checksum_rows {
        sums.push_str(hash);
        sums.push_str("  ");
        sums.push_str(name);
        sums.push('\n');
    }
    std::fs::write(params.out_dir.join(SHA256SUMS_ASSET_NAME), sums)
        .context("failed writing SHA256SUMS")?;
    std::fs::write(
        params.out_dir.join("publisher.pub.hex"),
        format!("{pubkey_hex}\n"),
    )
    .context("failed writing publisher.pub.hex")?;

    Ok(PackReleaseOutput {
        manifest,
        pubkey_hex,
        out_dir: params.out_dir.clone(),
    })
}

/// Verifies a module manifest's Ed25519 signature and optional binary SHA-256.
pub fn verify_module_manifest_file(
    manifest_path: &Path,
    pubkey_hex: &str,
    artifact_path: Option<&Path>,
) -> Result<ModuleManifest> {
    let raw = std::fs::read_to_string(manifest_path)
        .with_context(|| format!("failed reading manifest {}", manifest_path.display()))?;
    let manifest: ModuleManifest = if raw.trim_start().starts_with('{') {
        serde_json::from_str(&raw).context("failed parsing JSON module manifest")?
    } else {
        serde_yaml::from_str(&raw).context("failed parsing YAML module manifest")?
    };

    ModuleRegistry::verify_manifest(pubkey_hex, &manifest)?;

    if let Some(artifact) = artifact_path {
        let (actual_sha, _) = sha256_file(artifact)?;
        if !constant_time_str_eq(&actual_sha, &manifest.sha256.to_ascii_lowercase()) {
            bail!(
                "artifact sha256 mismatch: manifest expects {}, got {}",
                manifest.sha256,
                actual_sha
            );
        }
    }

    Ok(manifest)
}

fn validate_update_url(url: &str) -> Result<()> {
    let parsed = Url::parse(url).with_context(|| format!("invalid update URL '{url}'"))?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let is_loopback = parsed.host_str().is_some_and(|h| {
                h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "[::1]"
            });
            if is_loopback {
                Ok(())
            } else {
                bail!("refusing insecure non-loopback HTTP update URL '{url}'")
            }
        }
        other => bail!("unsupported update URL scheme '{other}'"),
    }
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

async fn download_bounded(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    validate_update_url(url)?;
    let mut resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("failed downloading {url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error downloading {url}"))?;
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .context("failed reading response chunk")?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            bail!("downloaded payload from {url} exceeded {max_bytes} bytes limit");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Runs `cardo self-update` supporting `--check`, `--apply`, and `--rollback`
/// with `socks5h://` proxy, IdleGate, `qbsdiff` delta, and strict SHA-256 + Ed25519 verification.
pub async fn run_self_update(opts: &SelfUpdateOptions) -> Result<SelfUpdateOutcome> {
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
        opts.config.proxy_url.as_deref(),
    )?;

    let releases_url = format!(
        "{}/repos/{}/releases?per_page=30",
        opts.config.api_base.trim_end_matches('/'),
        opts.config.repo.trim()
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
        .context("failed querying releases endpoint")?
        .error_for_status()
        .context("releases endpoint returned error")?
        .json()
        .await
        .context("failed parsing releases JSON")?;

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

    let (idle_gate_allowed, defer_reasons) = evaluate_current_idle_gate(
        &opts.config,
        opts.active_streams,
        opts.idle_for_secs,
        opts.config_tx_active,
    );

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
        .config
        .publisher_pubkey_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("update.publisher_pubkey_hex is required to verify signed updates")
        })?;
    verify_ed25519_pubkey_hex(pubkey_hex)?;

    let stage_dir = tempfile::tempdir().context("failed creating update staging directory")?;
    let staged_path = stage_dir.path().join(format!("{}.staged", opts.component));

    let mut applied_via = "full";
    if let Some(delta) = matching_delta
        && let Some(delta_asset) = release.assets.iter().find(|a| a.name == delta.asset_name)
    {
        let old_bytes = std::fs::read(&target_bin)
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

        std::fs::write(&staged_path, &full_bytes)
            .with_context(|| format!("failed writing staged binary {}", staged_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&staged_path, std::fs::Permissions::from_mode(0o755))?;
        }
        applied_via = if matching_delta.is_some() {
            "fallback_full"
        } else {
            "full"
        };
    }

    // Offline self-check: run staged binary `--version` via safe allowlisted runner when executable.
    if let Some(staged_str) = staged_path.to_str()
        && let Ok(out) =
            run_cmd_with_allowlist(staged_str, &["--version"], None, 5, &[staged_str]).await
        && out.status_code != 0
    {
        bail!(
            "staged binary --version check exited with status {}",
            out.status_code
        );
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
