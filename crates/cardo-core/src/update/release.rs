use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use semver::Version;
use serde::{Deserialize, Serialize};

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

pub fn parse_stable_semver(raw: &str) -> Result<Version> {
    let trimmed = raw.trim();
    let clean = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let ver = Version::parse(clean).with_context(|| format!("invalid semver '{raw}'"))?;
    if !ver.pre.is_empty() {
        bail!("pre-release version '{raw}' is excluded from stable updates");
    }
    Ok(ver)
}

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
