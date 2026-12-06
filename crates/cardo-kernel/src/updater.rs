//! Idle-aware incremental self-updater, release packer, and Ed25519 manifest
//! verifier for `cardo` CLI and Yin-plane status reporting.

use anyhow::{Context, Result, bail};
use cardo_core::CARDO_VERSION;
use cardo_core::config::UpdateConfig;
use cardo_core::crypto::{
    constant_time_str_eq, generate_ed25519_keypair, sha256_file, sha256_hex, sign_ed25519_hex,
};
use cardo_core::model::{ApiEnvelope, HealthzResponse, UpdateStatusView};
use cardo_core::module::ModuleManifest;
pub use cardo_core::update::{
    ComponentUpdateOptions, MANIFEST_ASSET_NAME, SHA256SUMS_ASSET_NAME, SelfUpdateOutcome,
    current_platform,
};
use cardo_core::update::{
    IdleGateConfig, IdleGateDecision, IdleGateInput, MAX_BINARY_BYTES, SignedReleaseArtifact,
    SignedReleaseDelta, SignedReleaseManifest, apply_delta, backup_path_for, build_http_client,
    create_delta, evaluate_idle_gate, merge_signed_manifests, parse_stable_semver,
    run_component_self_update,
};
use cardo_modules::sandbox::verify_signed_manifest;
use chrono::Utc;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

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
    pub merge: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PackReleaseOutput {
    pub manifest: SignedReleaseManifest,
    pub pubkey_hex: String,
    pub out_dir: PathBuf,
}

#[derive(Clone)]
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
    pub verify_staged_binary: bool,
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
    let raw = std::fs::read(key_path) // ASYNC-SYNC-OK: sync CLI-only path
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

    std::fs::create_dir_all(&params.out_dir) // ASYNC-SYNC-OK: sync CLI-only path
        .with_context(|| {
            format!(
                "failed creating output directory {}",
                params.out_dir.display()
            )
        })?;

    let new_bytes = std::fs::read(&params.new_bin) // ASYNC-SYNC-OK: sync CLI-only path
        .with_context(|| format!("failed reading new binary {}", params.new_bin.display()))?;
    if new_bytes.is_empty() || new_bytes.len() as u64 > MAX_BINARY_BYTES {
        bail!(
            "new binary size {} out of bounds (1..={MAX_BINARY_BYTES})",
            new_bytes.len()
        );
    }

    let asset_name = format!("{}-{}", params.component, params.platform);
    let out_bin = params.out_dir.join(&asset_name);
    std::fs::write(&out_bin, &new_bytes) // ASYNC-SYNC-OK: sync CLI-only path
        .with_context(|| format!("failed writing {}", out_bin.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&out_bin, std::fs::Permissions::from_mode(0o755)); // ASYNC-SYNC-OK: sync CLI-only path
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
        let old_bytes = std::fs::read(old_path) // ASYNC-SYNC-OK: sync CLI-only path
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
            std::fs::write(&delta_path, &patch_bytes) // ASYNC-SYNC-OK: sync CLI-only path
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

    let mut manifest = SignedReleaseManifest {
        schema_version: 1,
        version: target_ver.to_string(),
        tag: format!("v{target_ver}"),
        published_at: Utc::now(),
        artifacts,
        deltas,
    };

    let manifest_path = params.out_dir.join(MANIFEST_ASSET_NAME);
    if params.merge && manifest_path.exists() {
        let existing_bytes = std::fs::read(&manifest_path) // ASYNC-SYNC-OK: sync CLI-only path
            .with_context(|| format!("failed reading existing {}", manifest_path.display()))?;
        let existing: SignedReleaseManifest = serde_json::from_slice(&existing_bytes)
            .context("failed parsing existing release-manifest.json for merge")?;
        manifest = merge_signed_manifests(&[existing, manifest])?;
    }

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let manifest_sha = sha256_hex(&manifest_bytes);
    std::fs::write(&manifest_path, &manifest_bytes) // ASYNC-SYNC-OK: sync CLI-only path
        .context("failed writing release-manifest.json")?;

    let mut checksum_map = std::collections::BTreeMap::<String, String>::new();
    for art in &manifest.artifacts {
        checksum_map.insert(art.asset_name.clone(), art.sha256.clone());
    }
    for d in &manifest.deltas {
        checksum_map.insert(d.asset_name.clone(), d.patch_sha256.clone());
    }
    for (hash, name) in checksum_rows {
        checksum_map.insert(name, hash);
    }
    checksum_map.insert(MANIFEST_ASSET_NAME.to_string(), manifest_sha);

    let mut sums = String::new();
    for (name, hash) in &checksum_map {
        sums.push_str(hash);
        sums.push_str("  ");
        sums.push_str(name);
        sums.push('\n');
    }
    std::fs::write(params.out_dir.join(SHA256SUMS_ASSET_NAME), sums) // ASYNC-SYNC-OK: sync CLI-only path
        .context("failed writing SHA256SUMS")?;
    let pubkey_path = params.out_dir.join("publisher.pub.hex");
    std::fs::write(&pubkey_path, format!("{pubkey_hex}\n")) // ASYNC-SYNC-OK: sync CLI-only path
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
    let raw = std::fs::read_to_string(manifest_path) // ASYNC-SYNC-OK: sync CLI-only path
        .with_context(|| format!("failed reading manifest {}", manifest_path.display()))?;
    let manifest: ModuleManifest = if raw.trim_start().starts_with('{') {
        serde_json::from_str(&raw).context("failed parsing JSON module manifest")?
    } else {
        serde_yaml::from_str(&raw).context("failed parsing YAML module manifest")?
    };

    let _guard = verify_signed_manifest(pubkey_hex, &manifest, manifest.slot)?;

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

/// Live IdleGate snapshot queried from a running local `cardo` daemon's `/healthz` endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveDaemonIdleState {
    pub active_streams: usize,
    pub idle_gate_ready: bool,
}

/// Queries local `http://{bind_host}:{port}/healthz` with a short 2s timeout (bypassing proxies)
/// to inspect live `active_streams` and `idle_gate_ready`. Returns `None` when no daemon is listening.
pub async fn probe_local_daemon_health(bind_host: &str, port: u16) -> Option<LiveDaemonIdleState> {
    let host = if bind_host.contains(':') && !bind_host.starts_with('[') {
        format!("[{bind_host}]")
    } else {
        bind_host.trim().to_string()
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    let url = format!("http://{host}:{port}/healthz");
    let client = build_http_client(
        &format!("cardo/{CARDO_VERSION}"),
        None,
        Duration::from_secs(2),
        true,
        true,
    )
    .ok()?;
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let env: ApiEnvelope<HealthzResponse> = resp.json().await.ok()?;
    let data = env.data?;
    Some(LiveDaemonIdleState {
        active_streams: data.active_streams,
        idle_gate_ready: data.idle_gate_ready,
    })
}

/// Runs `cardo self-update` supporting `--check`, `--apply`, and `--rollback`
/// by delegating to the unified `cardo_core::update::run_component_self_update`.
pub async fn run_self_update(opts: &SelfUpdateOptions) -> Result<SelfUpdateOutcome> {
    let component_opts = ComponentUpdateOptions {
        component: opts.component.clone(),
        current_version: opts.current_version.clone(),
        repo: opts.config.repo.clone(),
        api_base: opts.config.api_base.clone(),
        publisher_pubkey_hex: opts.config.publisher_pubkey_hex.clone(),
        proxy_url: opts.config.proxy_url.clone(),
        idle_gate: IdleGateConfig {
            window_start_hhmm: opts.config.idle_window_start.clone(),
            window_end_hhmm: opts.config.idle_window_end.clone(),
            min_idle_secs: opts.config.min_idle_secs,
        },
        target_version: opts.target_version.clone(),
        check_only: opts.check_only,
        rollback: opts.rollback,
        bin_path: opts.bin_path.clone(),
        force_idle: opts.force_idle,
        active_streams: opts.active_streams,
        idle_for_secs: opts.idle_for_secs,
        config_tx_active: opts.config_tx_active,
        github_token: opts.github_token.clone(),
        verify_staged_binary: opts.verify_staged_binary,
    };
    run_component_self_update(&component_opts).await
}

impl std::fmt::Debug for SelfUpdateOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelfUpdateOptions")
            .field("component", &self.component)
            .field("current_version", &self.current_version)
            .field("target_version", &self.target_version)
            .field("check_only", &self.check_only)
            .field("rollback", &self.rollback)
            .field(
                "github_token",
                &self.github_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}
