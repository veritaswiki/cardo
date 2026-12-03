//! Idle-aware incremental self-updater:
//! - Stable-only SemVer release selection (`draft == false && prerelease == false`)
//! - `qbsdiff` (`bsdiff40`) binary delta creation & application
//! - Mandatory SHA-256 + Ed25519 signature verification before disk commit
//! - `reqwest` HTTP client builder with `socks5h://` / `http://` proxy support
//! - `IdleGate` state machine (zero active streams + idle window + min idle secs + no config tx)
//! - Atomic staging + `.bak` backup + `rollback_from_bak`

use crate::crypto::{constant_time_str_eq, sha256_hex};
use crate::module::verify_ed25519_hex;
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use qbsdiff::{Bsdiff, Bspatch};
use semver::Version;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

pub const MAX_BINARY_BYTES: u64 = 64 * 1024 * 1024;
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
// HTTP Client Builder (with socks5h:// and http:// proxy support)
// ---------------------------------------------------------------------------

/// Builds a `reqwest::Client` configured for self-updates, supporting optional
/// `socks5h://`, `socks5://`, `http://`, or `https://` proxy URLs.
pub fn build_update_http_client(
    user_agent: &str,
    proxy_url: Option<&str>,
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent(user_agent)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120));

    if let Some(raw_proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = Url::parse(raw_proxy)
            .with_context(|| format!("invalid update proxy URL '{raw_proxy}'"))?;
        if !matches!(parsed.scheme(), "http" | "https" | "socks5" | "socks5h") {
            bail!(
                "unsupported update proxy scheme '{}' (expected http, https, socks5, or socks5h)",
                parsed.scheme()
            );
        }
        let proxy = reqwest::Proxy::all(raw_proxy)
            .with_context(|| format!("failed configuring reqwest proxy '{raw_proxy}'"))?;
        builder = builder.proxy(proxy);
    }

    builder
        .build()
        .context("failed building update HTTP client")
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
    if hh_str.len() != 2 || mm_str.len() != 2 {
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
    let tmp = temp_sibling_for(dest, "stage")?;
    let res = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o700);
        }
        let mut file = opts
            .open(&tmp)
            .with_context(|| format!("failed creating staged file {}", tmp.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("failed writing staged file {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("failed fsyncing staged file {}", tmp.display()))?;
        std::fs::rename(&tmp, dest)
            .with_context(|| format!("failed finalizing staged file {}", dest.display()))?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

fn atomic_replace_from(src: &Path, dst: &Path) -> Result<()> {
    let tmp = temp_sibling_for(dst, "swap")?;
    let res = (|| -> Result<()> {
        let bytes = std::fs::read(src)
            .with_context(|| format!("failed reading source binary {}", src.display()))?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o755);
        }
        let mut file = opts
            .open(&tmp)
            .with_context(|| format!("failed creating swap temp {}", tmp.display()))?;
        file.write_all(&bytes)
            .with_context(|| format!("failed writing swap temp {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("failed fsyncing swap temp {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dst)
                .map(|m| m.permissions().mode() | 0o700)
                .unwrap_or(0o755);
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("failed setting executable mode on {}", tmp.display()))?;
        }
        std::fs::rename(&tmp, dst)
            .with_context(|| format!("failed atomically replacing {}", dst.display()))?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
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
