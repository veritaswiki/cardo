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
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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

pub fn rollback_from_bak(target_path: &Path) -> Result<PathBuf> {
    let bak_path = backup_path_for(target_path)?;
    if !bak_path.exists() {
        bail!("backup binary '{}' does not exist", bak_path.display());
    }
    atomic_replace_from(&bak_path, target_path)?;
    Ok(target_path.to_path_buf())
}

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

const MAX_RELEASES_JSON_BYTES: usize = 2 * MAX_MANIFEST_BYTES;

fn is_metadata_host(host: &str) -> bool {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(trimmed);
    let normalized = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        normalized.as_str(),
        "metadata.google.internal" | "metadata.goog"
    ) {
        return true;
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4 == Ipv4Addr::new(169, 254, 169, 254),
            IpAddr::V6(v6) => {
                v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4 == Ipv4Addr::new(169, 254, 169, 254))
            }
        };
    }
    false
}

fn validate_repo_slug(raw: &str) -> Result<&str> {
    let trimmed = raw.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        bail!("invalid repository slug '{}'", redact_text(trimmed));
    };
    if name.contains('/') {
        bail!("invalid repository slug '{}'", redact_text(trimmed));
    }
    let valid_seg = |seg: &str| {
        (1..=100).contains(&seg.len())
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    if !valid_seg(owner) || !valid_seg(name) {
        bail!("invalid repository slug '{}'", redact_text(trimmed));
    }
    Ok(trimmed)
}

pub fn validate_update_url(url: &str) -> Result<()> {
    let safe_url = redact_text(url);
    let parsed =
        Url::parse(url.trim()).with_context(|| format!("invalid update URL '{safe_url}'"))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        bail!("unsupported update URL scheme '{}'", parsed.scheme());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("refusing update URL with embedded credentials '{safe_url}'");
    }
    let Some(host) = parsed.host_str() else {
        bail!("update URL '{safe_url}' must specify a host");
    };
    if is_metadata_host(host) {
        bail!("refusing cloud metadata update URL '{safe_url}'");
    }
    if parsed.scheme() == "http" && !is_loopback_host(host) {
        bail!("refusing insecure non-loopback HTTP update URL '{safe_url}'");
    }
    Ok(())
}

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

    let repo_slug = validate_repo_slug(&opts.repo)?;
    let releases_url = format!(
        "{}/repos/{repo_slug}/releases?per_page=30",
        opts.api_base.trim_end_matches('/')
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
    let mut resp = req
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("failed querying releases endpoint: {}", e.without_url()))?
        .error_for_status()
        .map_err(|e| anyhow::anyhow!("releases endpoint returned error: {}", e.without_url()))?;
    let mut releases_bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| anyhow::anyhow!("failed reading releases response: {}", e.without_url()))?
    {
        if releases_bytes.len().saturating_add(chunk.len()) > MAX_RELEASES_JSON_BYTES {
            bail!("releases response exceeded {MAX_RELEASES_JSON_BYTES} bytes limit");
        }
        releases_bytes.extend_from_slice(&chunk);
    }
    let releases: Vec<ReleaseInfo> =
        serde_json::from_slice(&releases_bytes).context("failed parsing releases JSON")?;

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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_opts(api_base: String, repo: String) -> ComponentUpdateOptions {
        ComponentUpdateOptions {
            component: "cardo".to_string(),
            current_version: "0.1.0".to_string(),
            repo,
            api_base,
            publisher_pubkey_hex: None,
            proxy_url: None,
            idle_gate: IdleGateConfig::default(),
            target_version: None,
            check_only: true,
            rollback: false,
            bin_path: Some(PathBuf::from("/tmp/cardo-test-bin")),
            force_idle: true,
            active_streams: 0,
            idle_for_secs: 600,
            config_tx_active: false,
            github_token: None,
            verify_staged_binary: false,
        }
    }

    #[test]
    fn component_update_options_debug_redacts_token_and_proxy() {
        let mut opts = sample_opts(
            "https://api.github.com".to_string(),
            "example-org/cardo".to_string(),
        );
        let tok = ["ghp", "_", "super_secret_token_987654321"].concat();
        opts.github_token = Some(tok.clone());
        let proxy_pass = "proxypass123";
        opts.proxy_url =
            Some(["http://", "proxyuser", ":", proxy_pass, "@127.0.0.1:8080"].concat());
        let formatted = format!("{opts:?}");
        assert!(formatted.contains("[REDACTED]"));
        assert!(!formatted.contains(&tok));
        assert!(!formatted.contains(proxy_pass));
    }

    #[test]
    fn validate_update_url_rejects_credentials_and_metadata_hosts() {
        let cred_pair = [
            "https://",
            "u",
            ":",
            "p",
            "@api.github.com/repos/example-org/cardo/releases",
        ]
        .concat();
        let cred_user = [
            "https://",
            "u",
            "@api.github.com/repos/example-org/cardo/releases",
        ]
        .concat();
        let meta_v4 = Ipv4Addr::new(169, 254, 169, 254);
        assert!(validate_update_url(&cred_pair).is_err());
        assert!(validate_update_url(&cred_user).is_err());
        for bad in [
            format!("http://{meta_v4}/latest/meta-data/"),
            format!("https://{meta_v4}/latest/meta-data/"),
            "https://metadata.google.internal/computeMetadata/v1/".to_string(),
            "https://metadata.google.internal./computeMetadata/v1/".to_string(),
            "https://metadata.goog/computeMetadata/v1/".to_string(),
            "https://[fd00:ec2::254]/latest/meta-data/".to_string(),
            format!("https://[::ffff:{meta_v4}]/latest/meta-data/"),
        ] {
            assert!(
                validate_update_url(&bad).is_err(),
                "update URL '{bad}' must be rejected"
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn run_component_self_update_rejects_traversal_repo_and_oversized_releases() {
        for bad_repo in [
            "../evil",
            "example-org/../evil",
            "example-org/cardo?extra=1",
            "example-org/cardo#frag",
            "example-org/cardo/extra",
            "only-one-segment",
        ] {
            let opts = sample_opts("http://127.0.0.1:1".to_string(), bad_repo.to_string());
            let err = run_component_self_update(&opts).await.unwrap_err();
            assert!(
                err.to_string().contains("invalid repository slug"),
                "repo '{bad_repo}' must fail validation, got: {err}"
            );
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let payload_len = MAX_RELEASES_JSON_BYTES + 1024;
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {payload_len}\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let chunk = vec![b' '; 64 * 1024];
                let mut remaining = payload_len;
                while remaining > 0 {
                    let n = remaining.min(chunk.len());
                    if sock.write_all(&chunk[..n]).await.is_err() {
                        break;
                    }
                    remaining -= n;
                }
            }
        });

        let opts = sample_opts(format!("http://{addr}"), "example-org/cardo".to_string());
        let err = run_component_self_update(&opts).await.unwrap_err();
        assert!(
            err.to_string().contains("exceeded"),
            "oversized releases JSON must be rejected, got: {err}"
        );
        let _ = server.await;
    }
}
