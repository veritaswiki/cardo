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
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_SIGNING_KEY_BYTES: u64 = 256;
const MAX_MANIFEST_FILE_BYTES: u64 = 512 * 1024;
const MAX_HEALTHZ_BODY_BYTES: usize = 64 * 1024;

struct ZeroizingBytes(Vec<u8>);

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        self.0.clear();
    }
}

struct ZeroizingSeed([u8; 32]);

impl Drop for ZeroizingSeed {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let link_meta =
        std::fs::symlink_metadata(path) // ASYNC-SYNC-OK: sync CLI-only path
            .with_context(|| format!("failed reading metadata for {}", path.display()))?;
    if link_meta.file_type().is_symlink() {
        bail!("refusing to read symlink {}", path.display());
    }
    if !link_meta.file_type().is_file() {
        bail!("refusing to read non-regular file {}", path.display());
    }
    if link_meta.len() > max_bytes {
        bail!(
            "file {} size {} exceeds maximum allowed {} bytes",
            path.display(),
            link_meta.len(),
            max_bytes
        );
    }
    let file = std::fs::File::open(path) // ASYNC-SYNC-OK: sync CLI-only path
        .with_context(|| format!("failed opening file {}", path.display()))?;
    let opened_meta = file
        .metadata()
        .with_context(|| format!("failed reading opened metadata for {}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        bail!("refusing to read non-regular file {}", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if link_meta.dev() != opened_meta.dev() || link_meta.ino() != opened_meta.ino() {
            bail!("file identity changed while opening {}", path.display());
        }
    }
    if opened_meta.len() > max_bytes {
        bail!(
            "file {} size {} exceeds maximum allowed {} bytes",
            path.display(),
            opened_meta.len(),
            max_bytes
        );
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("failed reading file {}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        bail!(
            "file {} exceeds maximum allowed {} bytes",
            path.display(),
            max_bytes
        );
    }
    Ok(buf)
}

fn resolve_loopback_probe_host(bind_host: &str) -> Option<String> {
    if bind_host.is_empty()
        || bind_host
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '@' | '/' | '?' | '#' | '\\'))
    {
        return None;
    }
    if bind_host.eq_ignore_ascii_case("localhost") {
        return Some("localhost".to_string());
    }
    let unbracketed = bind_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(bind_host);
    let ip: IpAddr = unbracketed.parse().ok()?;
    match ip {
        IpAddr::V4(v4) if v4.is_loopback() => Some(v4.to_string()),
        IpAddr::V4(v4) if v4.is_unspecified() => Some("127.0.0.1".to_string()),
        IpAddr::V6(v6) if v6.is_loopback() => Some(format!("[{v6}]")),
        IpAddr::V6(v6) if v6.is_unspecified() => Some("[::1]".to_string()),
        _ => None,
    }
}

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
    let raw = ZeroizingBytes(
        read_regular_file_bounded(key_path, MAX_SIGNING_KEY_BYTES)
            .with_context(|| format!("failed reading signing key file {}", key_path.display()))?,
    );
    let mut seed = ZeroizingSeed([0u8; 32]);
    if raw.0.len() == 32 {
        seed.0.copy_from_slice(&raw.0);
    } else {
        let text =
            std::str::from_utf8(&raw.0).context("signing key must be 32 raw bytes or hex")?;
        let decoded =
            ZeroizingBytes(hex::decode(text.trim()).context("invalid hex in signing key file")?);
        if decoded.0.len() != 32 {
            bail!("signing key hex must decode to exactly 32 bytes");
        }
        seed.0.copy_from_slice(&decoded.0);
    }
    let sk = SigningKey::from_bytes(&seed.0);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    Ok((sk, pk_hex))
}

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

    let new_bytes = read_regular_file_bounded(&params.new_bin, MAX_BINARY_BYTES)
        .with_context(|| format!("failed reading new binary {}", params.new_bin.display()))?;
    if new_bytes.is_empty() {
        bail!("new binary size 0 out of bounds (1..={MAX_BINARY_BYTES})");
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
        let old_bytes = read_regular_file_bounded(old_path, MAX_BINARY_BYTES)
            .with_context(|| format!("failed reading old binary {}", old_path.display()))?;
        let from_sha256 = sha256_hex(&old_bytes);
        if from_sha256 != to_sha256 {
            let patch_bytes = create_delta(&old_bytes, &new_bytes)?;
            let patch_sha256 = sha256_hex(&patch_bytes);
            let patch_size = patch_bytes.len() as u64;
            let patch_ed25519_sig = sign_ed25519_hex(&signing_key, &patch_bytes);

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
    let has_manifest = std::fs::symlink_metadata(&manifest_path).is_ok(); // ASYNC-SYNC-OK: sync
    if params.merge && has_manifest {
        let existing_bytes = read_regular_file_bounded(&manifest_path, MAX_MANIFEST_FILE_BYTES)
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

pub fn verify_module_manifest_file(
    manifest_path: &Path,
    pubkey_hex: &str,
    artifact_path: Option<&Path>,
) -> Result<ModuleManifest> {
    let raw_bytes = read_regular_file_bounded(manifest_path, MAX_MANIFEST_FILE_BYTES)
        .with_context(|| format!("failed reading manifest {}", manifest_path.display()))?;
    let raw = String::from_utf8(raw_bytes)
        .with_context(|| format!("manifest {} is not valid UTF-8", manifest_path.display()))?;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveDaemonIdleState {
    pub active_streams: usize,
    pub idle_gate_ready: bool,
}

pub async fn probe_local_daemon_health(bind_host: &str, port: u16) -> Option<LiveDaemonIdleState> {
    if port == 0 {
        return None;
    }
    let host = resolve_loopback_probe_host(bind_host)?;
    let url = format!("http://{host}:{port}/healthz");
    let client = build_http_client(
        &format!("cardo/{CARDO_VERSION}"),
        None,
        Duration::from_secs(2),
        true,
        true,
    )
    .ok()?;
    let mut resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_HEALTHZ_BODY_BYTES as u64)
    {
        return None;
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if body.len().saturating_add(chunk.len()) > MAX_HEALTHZ_BODY_BYTES {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    let env: ApiEnvelope<HealthzResponse> = serde_json::from_slice(&body).ok()?;
    let data = env.data?;
    Some(LiveDaemonIdleState {
        active_streams: data.active_streams,
        idle_gate_ready: data.idle_gate_ready,
    })
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn signing_key_rejects_oversized_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key_path = dir.path().join("oversized.key");
        let payload = vec![b'a'; (MAX_SIGNING_KEY_BYTES + 1) as usize];
        std::fs::write(&key_path, payload)?;

        let err = load_or_generate_signing_key(Some(&key_path)).err();
        assert!(err.is_some());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn signing_key_rejects_symlink() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let real_path = dir.path().join("real.key");
        std::fs::write(&real_path, [7u8; 32])?;
        let link_path = dir.path().join("link.key");
        std::os::unix::fs::symlink(&real_path, &link_path)?;

        let err = load_or_generate_signing_key(Some(&link_path)).err();
        assert!(err.is_some());
        Ok(())
    }

    #[test]
    fn manifest_file_rejects_oversized_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let manifest_path = dir.path().join("oversized.json");
        let payload = vec![b'{'; (MAX_MANIFEST_FILE_BYTES + 1) as usize];
        std::fs::write(&manifest_path, payload)?;
        let pubkey_hex = "00".repeat(32);

        let err = verify_module_manifest_file(&manifest_path, &pubkey_hex, None).err();
        assert!(err.is_some());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn manifest_file_rejects_symlink() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let real_path = dir.path().join("real.json");
        std::fs::write(&real_path, "{}")?;
        let link_path = dir.path().join("link.json");
        std::os::unix::fs::symlink(&real_path, &link_path)?;
        let pubkey_hex = "00".repeat(32);

        let err = verify_module_manifest_file(&link_path, &pubkey_hex, None).err();
        assert!(err.is_some());
        Ok(())
    }

    #[test]
    fn resolve_loopback_probe_host_allows_loopback_and_unspecified() {
        assert_eq!(
            resolve_loopback_probe_host("127.0.0.1").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            resolve_loopback_probe_host("localhost").as_deref(),
            Some("localhost")
        );
        assert_eq!(
            resolve_loopback_probe_host("LOCALHOST").as_deref(),
            Some("localhost")
        );
        assert_eq!(resolve_loopback_probe_host("::1").as_deref(), Some("[::1]"));
        assert_eq!(
            resolve_loopback_probe_host("[::1]").as_deref(),
            Some("[::1]")
        );
        assert_eq!(
            resolve_loopback_probe_host("0.0.0.0").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(resolve_loopback_probe_host("::").as_deref(), Some("[::1]"));
        assert_eq!(
            resolve_loopback_probe_host("[::]").as_deref(),
            Some("[::1]")
        );
    }

    #[tokio::test]
    async fn probe_local_daemon_health_rejects_non_loopback_and_injection() {
        let rejected_hosts = [
            "",
            "example.com",
            "192.168.1.1",
            "100.64.0.1",
            "127.0.0.1@example.com",
            "localhost/admin",
            "127.0.0.1?next=1",
            "127.0.0.1#frag",
            "127.0.0.1 ",
            "127.0.0.1\\path",
        ];
        for host in rejected_hosts {
            assert!(
                probe_local_daemon_health(host, 8080).await.is_none(),
                "expected rejection for host: {host}"
            );
        }
        assert!(probe_local_daemon_health("127.0.0.1", 0).await.is_none());
    }

    #[tokio::test]
    async fn probe_local_daemon_health_rejects_oversized_response() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut req_buf = [0u8; 512];
                let _ = socket.read(&mut req_buf).await;
                let oversized = "x".repeat(MAX_HEALTHZ_BODY_BYTES + 1024);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    oversized.len(),
                    oversized
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let result = probe_local_daemon_health("127.0.0.1", port).await;
        assert!(result.is_none());
        let _ = server.await;
        Ok(())
    }
}
