//! Idle-aware incremental self-updater:
//! - Stable-only SemVer release selection (`draft == false && prerelease == false`)
//! - `qbsdiff` (`bsdiff40`) binary delta creation & application
//! - Mandatory SHA-256 + Ed25519 signature verification before disk commit
//! - `reqwest` HTTP client builder with `socks5h://` / `http://` proxy support
//! - `IdleGate` state machine (zero active streams + idle window + min idle secs + no config tx)
//! - Atomic staging + `.bak` backup + `rollback_from_bak`

use self::apply::write_staged_executable;
use crate::crypto::{constant_time_str_eq, sha256_hex, verify_ed25519_hex};
use crate::redact::redact_text;
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use qbsdiff::{Bsdiff, Bspatch};
use semver::Version;
use serde::{Deserialize, Serialize};
use std::io::Cursor;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;
use url::Url;

pub const MAX_BINARY_BYTES: u64 = 64 * 1024 * 1024;
pub const MANIFEST_ASSET_NAME: &str = "release-manifest.json";
pub const SHA256SUMS_ASSET_NAME: &str = "SHA256SUMS";
pub(super) const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
pub(super) const IO_BUF_BYTES: usize = 64 * 1024;
pub(super) const DELTA_MIN_BYTES: usize = 16 * 1024;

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

mod apply;
pub use apply::*;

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
