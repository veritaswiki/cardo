use super::super::{MAX_MANIFEST_BYTES, ReleaseInfo, is_loopback_host};
use crate::redact::redact_text;
use anyhow::{Context, Result, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::Url;

pub(super) const MAX_RELEASES_JSON_BYTES: usize = 2 * MAX_MANIFEST_BYTES;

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
            IpAddr::V4(v4) => {
                v4 == Ipv4Addr::new(169, 254, 169, 254) || v4 == Ipv4Addr::new(100, 100, 100, 200)
            }
            IpAddr::V6(v6) => {
                v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                    || v6.to_ipv4_mapped().is_some_and(|v4| {
                        v4 == Ipv4Addr::new(169, 254, 169, 254)
                            || v4 == Ipv4Addr::new(100, 100, 100, 200)
                    })
            }
        };
    }
    false
}

pub(super) fn validate_repo_slug(raw: &str) -> Result<&str> {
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

pub(super) async fn fetch_releases_json(
    client: &reqwest::Client,
    api_base: &str,
    repo: &str,
    github_token: Option<&str>,
) -> Result<Vec<ReleaseInfo>> {
    let repo_slug = validate_repo_slug(repo)?;
    let trimmed_base = api_base.trim().trim_end_matches('/');
    let parsed_base = Url::parse(trimmed_base)
        .with_context(|| format!("invalid api_base URL '{}'", redact_text(trimmed_base)))?;
    if parsed_base.query().is_some() || parsed_base.fragment().is_some() {
        bail!(
            "refusing api_base URL with query or fragment '{}'",
            redact_text(trimmed_base)
        );
    }
    let releases_url = format!("{trimmed_base}/repos/{repo_slug}/releases?per_page=30");
    validate_update_url(&releases_url)?;

    let mut req = client
        .get(&releases_url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(tok) = github_token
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
    serde_json::from_slice(&releases_bytes).context("failed parsing releases JSON")
}
