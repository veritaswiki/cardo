//! Idle-aware incremental self-updater:
//! - Stable-only SemVer release selection (`draft == false && prerelease == false`)
//! - `qbsdiff` (`bsdiff40`) binary delta creation & application
//! - Mandatory SHA-256 + Ed25519 signature verification before disk commit
//! - `reqwest` HTTP client builder with `socks5h://` / `http://` proxy support
//! - `IdleGate` state machine (zero active streams + idle window + min idle secs + no config tx)
//! - Atomic staging + `.bak` backup + `rollback_from_bak`

use crate::crypto::{
    atomic_write_file_mode, constant_time_str_eq, sha256_file, sha256_hex, verify_ed25519_hex,
    verify_ed25519_pubkey_hex,
};
use crate::exec::run_cmd_with_allowlist;
use crate::redact::redact_text;
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use qbsdiff::{Bsdiff, Bspatch};
use semver::Version;
use serde::{Deserialize, Serialize};
use std::io::Cursor;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

pub const MAX_BINARY_BYTES: u64 = 64 * 1024 * 1024;
pub const MANIFEST_ASSET_NAME: &str = "release-manifest.json";
pub const SHA256SUMS_ASSET_NAME: &str = "SHA256SUMS";
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const IO_BUF_BYTES: usize = 64 * 1024;
const DELTA_MIN_BYTES: usize = 16 * 1024;

// ---------------------------------------------------------------------------
// Stable-Only SemVer Release Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ReleaseAssetInfo {
    pub name: String,
    pub browser_download_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub draft: bool,
    pub prerelease: bool,
    #[serde(default)]
    pub assets: Vec<ReleaseAssetInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SignedReleaseArtifact {
    pub component: String,
    pub platform: String,
    pub asset_name: String,
    pub size: u64,
    pub sha256: String,
    pub ed25519_sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SignedReleaseDelta {
    pub component: String,
    pub platform: String,
    pub asset_name: String,
    pub from_version: String,
    pub from_sha256: String,
    pub patch_size: u64,
    pub patch_sha256: String,
    pub patch_ed25519_sig: String,
    pub to_size: u64,
    pub to_sha256: String,
    pub to_ed25519_sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SignedReleaseManifest {
    pub schema_version: u32,
    pub version: String,
    pub tag: String,
    pub published_at: DateTime<Utc>,
    #[serde(default)]
    pub artifacts: Vec<SignedReleaseArtifact>,
    #[serde(default)]
    pub deltas: Vec<SignedReleaseDelta>,
}

/// Merges multiple single-platform `SignedReleaseManifest` values for the same
/// release version into one deterministic, deduplicated multi-platform manifest.
pub fn merge_signed_manifests(
    manifests: &[SignedReleaseManifest],
) -> Result<SignedReleaseManifest> {
    let Some(first) = manifests.first() else {
        bail!("cannot merge an empty slice of release manifests");
    };
    let mut merged = SignedReleaseManifest {
        schema_version: first.schema_version,
        version: first.version.clone(),
        tag: first.tag.clone(),
        published_at: first.published_at,
        artifacts: Vec::new(),
        deltas: Vec::new(),
    };
    for m in manifests {
        if m.version != merged.version || m.tag != merged.tag {
            bail!(
                "manifest version/tag mismatch during merge: expected {} ({}), got {} ({})",
                merged.version,
                merged.tag,
                m.version,
                m.tag
            );
        }
        if m.published_at > merged.published_at {
            merged.published_at = m.published_at;
        }
        for art in &m.artifacts {
            merged.artifacts.retain(|existing| {
                !(existing.component == art.component && existing.platform == art.platform)
            });
            merged.artifacts.push(art.clone());
        }
        for delta in &m.deltas {
            merged.deltas.retain(|existing| {
                !(existing.component == delta.component
                    && existing.platform == delta.platform
                    && existing
                        .from_sha256
                        .eq_ignore_ascii_case(&delta.from_sha256))
            });
            merged.deltas.push(delta.clone());
        }
    }
    merged.artifacts.sort_by(|a, b| {
        a.component
            .cmp(&b.component)
            .then_with(|| a.platform.cmp(&b.platform))
    });
    merged.deltas.sort_by(|a, b| {
        a.component
            .cmp(&b.component)
            .then_with(|| a.platform.cmp(&b.platform))
            .then_with(|| a.from_version.cmp(&b.from_version))
    });
    Ok(merged)
}

/// Parses a formal stable semantic version (`0.2.0` or `v0.2.0`), rejecting
/// pre-release identifiers (e.g. `-rc.1`, `-alpha.2`).
pub fn parse_stable_semver(raw: &str) -> Result<Version> {
    let trimmed = raw.trim();
    let clean = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let ver = Version::parse(clean).with_context(|| format!("invalid semver '{raw}'"))?;
    if !ver.pre.is_empty() {
        bail!("pre-release version '{raw}' is excluded from stable updates");
    }
    Ok(ver)
}

/// Selects the highest stable release (`draft == false && prerelease == false`)
/// or an exact requested `target_version`.
pub fn select_latest_stable_release(
    releases: &[ReleaseInfo],
    target_version: Option<&str>,
) -> Result<(ReleaseInfo, Version)> {
    let mut stable: Vec<(ReleaseInfo, Version)> = Vec::new();
    for rel in releases {
        if rel.draft || rel.prerelease {
            continue;
        }
        if let Ok(ver) = parse_stable_semver(&rel.tag_name) {
            stable.push((rel.clone(), ver));
        }
    }

    if let Some(wanted_raw) = target_version.map(str::trim).filter(|s| !s.is_empty()) {
        let wanted = parse_stable_semver(wanted_raw)?;
        stable
            .into_iter()
            .find(|(_, v)| v == &wanted)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "stable release '{wanted}' not found (drafts and prereleases are excluded)"
                )
            })
    } else {
        stable
            .into_iter()
            .max_by(|(_, a), (_, b)| a.cmp(b))
            .ok_or_else(|| anyhow::anyhow!("no stable releases found"))
    }
}

// ---------------------------------------------------------------------------
// qbsdiff (bsdiff40) Delta + SHA-256 + Ed25519 Verification
// ---------------------------------------------------------------------------

/// Generates a `bsdiff40` binary delta patch from `old_bytes` to `new_bytes`.
pub fn create_delta(old_bytes: &[u8], new_bytes: &[u8]) -> Result<Vec<u8>> {
    let mut patch = Vec::new();
    Bsdiff::new(old_bytes, new_bytes)
        .compare(Cursor::new(&mut patch))
        .context("failed generating bsdiff40 delta patch")?;
    Ok(patch)
}

/// Applies a `bsdiff40` delta patch in memory and strictly verifies:
/// 1. Optional Ed25519 signature over `delta_bytes` (if `delta_sig_hex` is `Some`),
/// 2. Patched target size within `MAX_BINARY_BYTES`,
/// 3. Constant-time SHA-256 match against `expected_target_sha256`,
/// 4. Strict Ed25519 signature `target_sig_hex` over the patched bytes.
///
/// Rejects tampered deltas or tampered target outputs before anything ever hits disk.
pub fn apply_delta(
    old_bytes: &[u8],
    delta_bytes: &[u8],
    expected_target_sha256: &str,
    publisher_pubkey_hex: &str,
    target_sig_hex: &str,
    delta_sig_hex: Option<&str>,
) -> Result<Vec<u8>> {
    if expected_target_sha256.len() != 64
        || !expected_target_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        bail!("invalid expected target sha256");
    }

    if let Some(sig) = delta_sig_hex {
        verify_ed25519_hex(publisher_pubkey_hex, delta_bytes, sig)
            .context("delta patch Ed25519 signature verification failed")?;
    }

    let patcher = Bspatch::new(delta_bytes)
        .context("failed parsing bsdiff40 patch header")?
        .buffer_size(IO_BUF_BYTES)
        .delta_min(DELTA_MIN_BYTES);

    let hinted = patcher.hint_target_size();
    if hinted == 0 || hinted > MAX_BINARY_BYTES {
        bail!("delta patch target size {hinted} exceeds safety bounds");
    }

    let mut patched = Vec::with_capacity(hinted as usize);
    patcher
        .apply(old_bytes, &mut patched)
        .context("failed applying bsdiff40 delta patch")?;

    if patched.len() as u64 != hinted {
        bail!(
            "patched size mismatch: header hinted {hinted}, got {}",
            patched.len()
        );
    }

    let actual_sha = sha256_hex(&patched);
    if !constant_time_str_eq(&actual_sha, &expected_target_sha256.to_ascii_lowercase()) {
        bail!(
            "patched artifact sha256 mismatch: expected {expected_target_sha256}, got {actual_sha}"
        );
    }

    verify_ed25519_hex(publisher_pubkey_hex, &patched, target_sig_hex)
        .context("patched artifact Ed25519 signature verification failed")?;

    Ok(patched)
}

/// Applies and cryptographically verifies a delta patch, then writes the verified
/// target binary to `staged_path` (never creating/leaving `staged_path` on failure).
#[allow(clippy::too_many_arguments)]
pub fn apply_delta_to_staged_file(
    old_bytes: &[u8],
    delta_bytes: &[u8],
    staged_path: &Path,
    expected_size: u64,
    expected_sha256: &str,
    publisher_pubkey_hex: &str,
    target_sig_hex: &str,
    delta_sig_hex: Option<&str>,
) -> Result<()> {
    let patched = apply_delta(
        old_bytes,
        delta_bytes,
        expected_sha256,
        publisher_pubkey_hex,
        target_sig_hex,
        delta_sig_hex,
    )?;
    if patched.len() as u64 != expected_size {
        bail!(
            "patched artifact size mismatch: expected {expected_size}, got {}",
            patched.len()
        );
    }
    write_staged_executable(staged_path, &patched)
}

// ---------------------------------------------------------------------------
// Shared HTTP Client Builder & Loopback Host Guard
// ---------------------------------------------------------------------------

/// Returns `true` when `host` refers to a loopback address (`localhost`, `127.x.x.x`, `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    let clean = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    clean.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Canonical `reqwest::Client` builder shared across Cardo core, modules, kernel,
/// and edge probe. Validates proxy schemes (`http`, `https`, `socks5`, `socks5h`)
/// and redacts proxy URLs in errors.
pub fn build_http_client(
    user_agent: &str,
    proxy_url: Option<&str>,
    timeout: Duration,
    no_proxy_when_unset: bool,
    disable_keepalive: bool,
) -> Result<reqwest::Client> {
    let connect_timeout = timeout.min(Duration::from_secs(10));
    let mut builder = reqwest::Client::builder()
        .user_agent(user_agent)
        .connect_timeout(connect_timeout)
        .timeout(timeout);

    if disable_keepalive {
        builder = builder.pool_max_idle_per_host(0);
    }

    if let Some(raw_proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = Url::parse(raw_proxy)
            .with_context(|| format!("invalid proxy URL '{}'", redact_text(raw_proxy)))?;
        if !matches!(parsed.scheme(), "http" | "https" | "socks5" | "socks5h") {
            bail!(
                "unsupported proxy scheme '{}' (expected http, https, socks5, or socks5h)",
                parsed.scheme()
            );
        }
        let proxy = reqwest::Proxy::all(raw_proxy).with_context(|| {
            format!(
                "failed configuring reqwest proxy '{}'",
                redact_text(raw_proxy)
            )
        })?;
        builder = builder.proxy(proxy);
    } else if no_proxy_when_unset {
        builder = builder.no_proxy();
    }

    builder.build().context("failed building HTTP client")
}

/// Builds a `reqwest::Client` configured for self-updates, supporting optional
/// `socks5h://`, `socks5://`, `http://`, or `https://` proxy URLs.
pub fn build_update_http_client(
    user_agent: &str,
    proxy_url: Option<&str>,
) -> Result<reqwest::Client> {
    build_http_client(
        user_agent,
        proxy_url,
        Duration::from_secs(120),
        false,
        false,
    )
}

// ---------------------------------------------------------------------------
// IdleGate State Machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IdleGateConfig {
    pub window_start_hhmm: String,
    pub window_end_hhmm: String,
    pub min_idle_secs: u64,
}

impl Default for IdleGateConfig {
    fn default() -> Self {
        Self {
            window_start_hhmm: "03:00".to_string(),
            window_end_hhmm: "05:00".to_string(),
            min_idle_secs: 120,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IdleGateInput {
    pub active_streams: usize,
    pub idle_for_secs: u64,
    pub config_tx_active: bool,
    pub now_hhmm: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum IdleGateDecision {
    Allowed,
    Deferred { reasons: Vec<String> },
}

/// Parses a 24-hour `HH:MM` clock string into minutes since midnight (`0..1440`).
pub fn parse_hhmm(raw: &str) -> Result<u16> {
    let trimmed = raw.trim();
    let Some((hh_str, mm_str)) = trimmed.split_once(':') else {
        bail!("invalid HH:MM time '{raw}'");
    };
    if hh_str.len() != 2
        || mm_str.len() != 2
        || !hh_str.bytes().all(|b| b.is_ascii_digit())
        || !mm_str.bytes().all(|b| b.is_ascii_digit())
    {
        bail!("time '{raw}' must use zero-padded HH:MM format");
    }
    let hh: u16 = hh_str
        .parse()
        .with_context(|| format!("invalid hour in '{raw}'"))?;
    let mm: u16 = mm_str
        .parse()
        .with_context(|| format!("invalid minute in '{raw}'"))?;
    if hh > 23 || mm > 59 {
        bail!("time '{raw}' out of range (00:00..=23:59)");
    }
    Ok(hh * 60 + mm)
}

/// Evaluates whether `now_min` falls inside `[start_min, end_min)`, supporting
/// midnight wrap-around windows such as `23:00`..`05:00`.
pub fn is_within_idle_window(now_min: u16, start_min: u16, end_min: u16) -> bool {
    if start_min == end_min {
        true
    } else if start_min < end_min {
        now_min >= start_min && now_min < end_min
    } else {
        now_min >= start_min || now_min < end_min
    }
}

/// Evaluates the Cardo idle-aware self-update gate.
pub fn evaluate_idle_gate(cfg: &IdleGateConfig, input: &IdleGateInput) -> Result<IdleGateDecision> {
    let start_min = parse_hhmm(&cfg.window_start_hhmm)?;
    let end_min = parse_hhmm(&cfg.window_end_hhmm)?;
    let now_min = parse_hhmm(&input.now_hhmm)?;

    let mut reasons = Vec::new();
    if input.active_streams > 0 {
        reasons.push(format!(
            "active_streams={} (must be 0)",
            input.active_streams
        ));
    }
    if input.config_tx_active {
        reasons.push("config_transaction_active".to_string());
    }
    if input.idle_for_secs < cfg.min_idle_secs {
        reasons.push(format!(
            "idle_for_secs={} < min_idle_secs={}",
            input.idle_for_secs, cfg.min_idle_secs
        ));
    }
    if !is_within_idle_window(now_min, start_min, end_min) {
        reasons.push(format!(
            "outside_idle_window({}..{}, now={})",
            cfg.window_start_hhmm, cfg.window_end_hhmm, input.now_hhmm
        ));
    }

    if reasons.is_empty() {
        Ok(IdleGateDecision::Allowed)
    } else {
        Ok(IdleGateDecision::Deferred { reasons })
    }
}

// ---------------------------------------------------------------------------
// Atomic Staging, `.bak` Backup, and Rollback
// ---------------------------------------------------------------------------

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

fn write_staged_executable(dest: &Path, bytes: &[u8]) -> Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_release_selector_skips_drafts_and_prereleases() {
        let releases = vec![
            ReleaseInfo {
                tag_name: "v0.3.0-rc.1".into(),
                draft: false,
                prerelease: true,
                assets: vec![],
            },
            ReleaseInfo {
                tag_name: "v0.4.0".into(),
                draft: true,
                prerelease: false,
                assets: vec![],
            },
            ReleaseInfo {
                tag_name: "v0.2.0".into(),
                draft: false,
                prerelease: false,
                assets: vec![],
            },
            ReleaseInfo {
                tag_name: "v0.1.5".into(),
                draft: false,
                prerelease: false,
                assets: vec![],
            },
        ];
        let (rel, ver) = select_latest_stable_release(&releases, None).unwrap();
        assert_eq!(rel.tag_name, "v0.2.0");
        assert_eq!(ver, Version::new(0, 2, 0));
        assert!(parse_stable_semver("0.2.0-beta.1").is_err());
    }

    #[test]
    fn http_client_supports_socks5h_and_http_proxies() {
        assert!(build_update_http_client("cardo/0.1.0", None).is_ok());
        assert!(build_update_http_client("cardo/0.1.0", Some("socks5h://127.0.0.1:7891")).is_ok());
        assert!(build_update_http_client("cardo/0.1.0", Some("http://127.0.0.1:7891")).is_ok());
        assert!(build_update_http_client("cardo/0.1.0", Some("ftp://127.0.0.1:21")).is_err());

        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("[::1]"));
        assert!(!is_loopback_host("example.com"));
        assert!(!is_loopback_host("100.64.0.10"));

        assert!(
            validate_update_url("https://api.github.com/repos/example-org/cardo/releases").is_ok()
        );
        assert!(validate_update_url("http://127.0.0.1:18080/releases").is_ok());
        let bad_err = validate_update_url("http://example.com/dl?token=secretval999").unwrap_err();
        assert!(!bad_err.to_string().contains("secretval999"));
    }

    #[test]
    fn atomic_swap_and_rollback_from_bak_work_on_tempfiles() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("cardo");
        let staged = dir.path().join("cardo.staged");
        std::fs::write(&target, b"binary-v1").unwrap();
        std::fs::write(&staged, b"binary-v2").unwrap();

        let bak = stage_and_swap_binary(&staged, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"binary-v2");
        assert_eq!(std::fs::read(&bak).unwrap(), b"binary-v1");

        rollback_from_bak(&target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"binary-v1");
    }
}
