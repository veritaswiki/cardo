use anyhow::{Context, Result, bail};
use cardo_core::crypto::{
    constant_time_str_eq, ensure_dir_0700, sha256_file, sha256_hex, write_file_0600,
};
use cardo_core::redact::redact_text;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, FileType};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

pub const RELEASES_DIR_NAME: &str = "releases";
pub const CURRENT_LINK_NAME: &str = "current";
pub const PREVIOUS_RELEASE_FILE: &str = ".previous-release";
pub const SHA256SUMS_FILE: &str = "SHA256SUMS";
pub const DEFAULT_KEEP_LAST_N: usize = 3;

const MAX_RELEASE_ID_LEN: usize = 128;
const MAX_MANIFEST_BYTES: u64 = 512 * 1024;
const MAX_PREVIOUS_META_BYTES: u64 = 256;
const MAX_MANIFEST_ENTRIES: usize = 1024;
const MAX_SCAN_DEPTH: usize = 16;

macro_rules! bail_scrub {
    ($($arg:tt)*) => {
        return Err(anyhow::anyhow!("{}", redact_text(&format!($($arg)*))))
    };
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct ReleaseRootSnapshot {
    pub root_exists: bool,
    pub active_release: Option<String>,
    pub previous_release: Option<String>,
    pub available_releases: Vec<String>,
    pub checksum_valid: bool,
    pub checksum_errors: Vec<String>,
    pub dirty_entries: Vec<String>,
    pub can_rollback: bool,
    pub healthy: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct ReleaseSupervisorSnapshot {
    #[serde(flatten)]
    pub root: ReleaseRootSnapshot,
    pub active_streams: usize,
    pub drain_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PromoteRequest {
    pub release_id: String,
    pub active_count: usize,
    #[serde(default)]
    pub force: bool,
    #[serde(default = "default_keep_last_n")]
    pub keep_last_n: usize,
    #[serde(default)]
    pub expected_manifest_sha256: Option<String>,
}

fn default_keep_last_n() -> usize {
    DEFAULT_KEEP_LAST_N
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct PromotePlan {
    pub target_release: String,
    pub current_release: Option<String>,
    pub manifest_sha256: String,
    pub verified_files: Vec<String>,
    pub prunable_releases: Vec<String>,
    pub active_count: usize,
    pub force: bool,
    pub allowed: bool,
    pub block_reasons: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct PromoteOutcome {
    pub previous_release: Option<String>,
    pub active_release: String,
    pub manifest_sha256: String,
    pub verified_files: Vec<String>,
    pub pruned_releases: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct RollbackRequest {
    pub active_count: usize,
    pub force: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct RollbackOutcome {
    pub rolled_back_from: Option<String>,
    pub active_release: String,
    pub manifest_sha256: String,
    pub verified_files: Vec<String>,
}

fn sio<T, E: std::fmt::Display>(res: std::result::Result<T, E>, label: &str) -> Result<T> {
    res.map_err(|e| anyhow::anyhow!("{}", redact_text(&format!("{label}: {e}"))))
}

fn lstat(p: &Path, label: &str) -> Result<FileType> {
    Ok(sio(fs::symlink_metadata(p), label)?.file_type())
}

fn lstat_opt(p: &Path, label: &str) -> Result<Option<FileType>> {
    match fs::symlink_metadata(p) {
        Ok(m) => Ok(Some(m.file_type())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => bail_scrub!("{label}: {e}"),
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn validate_release_id(raw: &str) -> Result<String> {
    let valid_byte = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    if raw.is_empty()
        || raw.len() > MAX_RELEASE_ID_LEN
        || raw.starts_with('.')
        || !raw.bytes().all(valid_byte)
    {
        bail_scrub!("invalid release identifier '{raw}'");
    }
    Ok(raw.to_string())
}

fn ensure_contained(base: &Path, rel: &Path) -> Result<PathBuf> {
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            bail_scrub!("disallowed component '{}'", rel.display());
        };
        cur.push(seg);
        if lstat(&cur, "stat")?.is_symlink() {
            bail_scrub!("symlink escape rejected at '{}'", cur.display());
        }
    }
    let canon = sio(fs::canonicalize(&cur), "canonicalize")?;
    if !canon.starts_with(base) || canon == base {
        bail_scrub!("path '{}' escapes contained root", canon.display());
    }
    Ok(canon)
}

fn read_contained(base: &Path, rel: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let canon = ensure_contained(base, rel)?;
    let file = sio(File::open(&canon), "open")?;
    if !sio(file.metadata(), "metadata")?.file_type().is_file() {
        bail_scrub!("not a regular file '{}'", canon.display());
    }
    let mut buf = Vec::new();
    sio(file.take(max_bytes + 1).read_to_end(&mut buf), "read")?;
    if buf.len() as u64 > max_bytes {
        bail_scrub!("file '{}' exceeded {max_bytes} bytes", canon.display());
    }
    Ok(buf)
}

fn parse_sha256sums(raw: &str) -> Result<BTreeMap<PathBuf, String>> {
    let mut entries = BTreeMap::new();
    for (idx, trimmed) in raw
        .lines()
        .enumerate()
        .map(|(i, l)| (i, l.trim()))
        .filter(|(_, l)| !l.is_empty())
    {
        if entries.len() >= MAX_MANIFEST_ENTRIES {
            bail!("SHA256SUMS exceeds {MAX_MANIFEST_ENTRIES} entries");
        }
        let Some((d, r)) = trimmed.split_once(char::is_whitespace) else {
            bail!("invalid SHA-256 line {}", idx + 1);
        };
        let (digest, art) = (d.trim(), r.trim());
        if !is_hex64(digest) {
            bail!("invalid SHA-256 digest on line {}", idx + 1);
        }
        if art.is_empty() || art == SHA256SUMS_FILE || art.starts_with(['/', '\\']) {
            bail_scrub!("invalid manifest artifact path '{art}'");
        }
        let mut rel = PathBuf::new();
        for comp in Path::new(art).components() {
            match comp {
                Component::Normal(s)
                    if s.to_str()
                        .is_some_and(|v| !v.is_empty() && !v.chars().any(char::is_control)) =>
                {
                    rel.push(s)
                }
                _ => bail_scrub!("disallowed artifact path '{art}'"),
            }
        }
        if rel.as_os_str().is_empty() || entries.insert(rel, digest.to_ascii_lowercase()).is_some()
        {
            bail_scrub!("invalid or duplicate SHA256SUMS entry '{art}'");
        }
    }
    if entries.is_empty() {
        bail!("SHA256SUMS manifest contains no artifact entries");
    }
    Ok(entries)
}

fn verify_release_dir(
    releases: &Path,
    release_id: &str,
    expected_sha: Option<&str>,
) -> Result<(String, Vec<String>, Vec<String>)> {
    let id = validate_release_id(release_id)?;
    let rel_canon = ensure_contained(releases, Path::new(&id))?;
    if !lstat(&rel_canon, "stat")?.is_dir() {
        bail_scrub!("release '{id}' is not a directory");
    }
    let m_bytes = read_contained(&rel_canon, Path::new(SHA256SUMS_FILE), MAX_MANIFEST_BYTES)
        .with_context(|| format!("missing or invalid {SHA256SUMS_FILE} in '{id}'"))?;
    let manifest_sha256 = sha256_hex(&m_bytes);
    if let Some(exp) = expected_sha.map(str::trim).filter(|s| !s.is_empty())
        && (!is_hex64(exp) || !constant_time_str_eq(&manifest_sha256, &exp.to_ascii_lowercase()))
    {
        bail_scrub!("manifest SHA-256 mismatch for '{id}'");
    }
    let expected = parse_sha256sums(
        &String::from_utf8(m_bytes).map_err(|_| anyhow::anyhow!("non-UTF8 SHA256SUMS"))?,
    )?;
    let mut verified_files = Vec::with_capacity(expected.len());
    for (rel_art, exp_hex) in &expected {
        let art_canon = ensure_contained(&rel_canon, rel_art)?;
        if !lstat(&art_canon, "stat")?.is_file() {
            bail_scrub!("artifact '{}' is not a file", rel_art.display());
        }
        let (actual_hex, _) = sio(sha256_file(&art_canon), "hash artifact")?;
        if !constant_time_str_eq(&actual_hex, exp_hex) {
            bail_scrub!("SHA-256 mismatch for '{}'", rel_art.display());
        }
        verified_files.push(rel_art.to_string_lossy().replace('\\', "/"));
    }
    let (mut disk_files, mut symlinks) = (BTreeSet::new(), Vec::new());
    let mut stack = vec![(rel_canon.clone(), PathBuf::new(), 0usize)];
    while let Some((dir, prefix, depth)) = stack.pop() {
        if depth > MAX_SCAN_DEPTH {
            bail!("release directory depth exceeds limit {MAX_SCAN_DEPTH}");
        }
        for item in sio(fs::read_dir(&dir), "read release dir")? {
            let entry = sio(item, "dir entry")?;
            let rel = prefix.join(entry.file_name());
            let ft = lstat(&entry.path(), "stat")?;
            if ft.is_symlink() {
                symlinks.push(redact_text(&rel.to_string_lossy()));
            } else if ft.is_dir() {
                let canon = sio(fs::canonicalize(entry.path()), "canonicalize subdir")?;
                if !canon.starts_with(&rel_canon) {
                    bail_scrub!("directory '{}' escapes root", rel.display());
                }
                stack.push((canon, rel, depth + 1));
            } else if ft.is_file() {
                disk_files.insert(rel);
            }
        }
    }
    if !symlinks.is_empty() {
        bail_scrub!("release '{id}' has symlink(s): {}", symlinks.join(", "));
    }
    let dirty = disk_files
        .into_iter()
        .filter(|f| f != Path::new(SHA256SUMS_FILE) && !expected.contains_key(f))
        .map(|f| redact_text(&format!("untracked_release_file:{id}/{}", f.display())))
        .collect();
    Ok((manifest_sha256, verified_files, dirty))
}

fn dir_canon(path: &Path, label: &str) -> Result<PathBuf> {
    let ft = lstat(path, label)?;
    if ft.is_symlink() || !ft.is_dir() {
        bail!("{label} must be a regular directory (not a symlink)");
    }
    sio(fs::canonicalize(path), label)
}

fn open_dirs(root: &Path) -> Result<(PathBuf, PathBuf)> {
    let rc = dir_canon(root, "release root")?;
    let rel = dir_canon(&rc.join(RELEASES_DIR_NAME), "releases")?;
    if !rel.starts_with(&rc) || rel == rc {
        bail!("releases directory escapes release root");
    }
    Ok((rc, rel))
}

fn open_dirs_0700(root: &Path) -> Result<(PathBuf, PathBuf)> {
    let (rc, rel) = open_dirs(root)?;
    ensure_dir_0700(&rc)?;
    ensure_dir_0700(&rel)?;
    Ok((rc, rel))
}

fn list_releases_sorted(releases: &Path) -> Result<(Vec<String>, Vec<String>)> {
    let (mut list, mut dirty) = (Vec::new(), Vec::new());
    for item in sio(fs::read_dir(releases), "list releases")? {
        let entry = sio(item, "releases entry")?;
        let name = entry.file_name().to_string_lossy().to_string();
        let ft = lstat(&entry.path(), "stat")?;
        if ft.is_symlink() {
            dirty.push(redact_text(&format!("escaping_or_symlink_release:{name}")));
        } else if !ft.is_dir() {
            dirty.push(redact_text(&format!("non_dir_release_entry:{name}")));
        } else if let Ok(id) = validate_release_id(&name) {
            list.push(id);
        } else {
            dirty.push(redact_text(&format!("invalid_release_name:{name}")));
        }
    }
    list.sort_by_key(|id| {
        let n: Vec<u64> = id
            .strip_prefix('v')
            .unwrap_or(id)
            .split('.')
            .filter_map(|s| s.parse().ok())
            .collect();
        (n, id.clone())
    });
    dirty.sort();
    Ok((list, dirty))
}

fn resolve_current(root: &Path, releases: &Path) -> Result<Option<String>> {
    let cur = root.join(CURRENT_LINK_NAME);
    let Some(ft) = lstat_opt(&cur, "stat current symlink")? else {
        return Ok(None);
    };
    if !ft.is_symlink() {
        bail!("current entry must be a symlink");
    }
    let raw = sio(fs::read_link(&cur), "read current")?;
    let res = sio(fs::canonicalize(root.join(raw)), "cur")?;
    if !res.starts_with(releases) || res.parent() != Some(releases) {
        bail_scrub!("current symlink escapes releases: '{}'", res.display());
    }
    let id = validate_release_id(res.file_name().and_then(|s| s.to_str()).context("cur")?)?;
    let aft = lstat(&releases.join(&id), "active")?;
    if aft.is_symlink() || !aft.is_dir() {
        bail_scrub!("active release '{id}' must be a regular directory");
    }
    Ok(Some(id))
}

fn read_previous(root: &Path) -> Result<Option<String>> {
    if lstat_opt(&root.join(PREVIOUS_RELEASE_FILE), "stat previous")?.is_none() {
        return Ok(None);
    }
    let bytes = read_contained(
        root,
        Path::new(PREVIOUS_RELEASE_FILE),
        MAX_PREVIOUS_META_BYTES,
    )?;
    let text = String::from_utf8(bytes).context("previous release not UTF-8")?;
    let t = text.trim();
    (!t.is_empty()).then(|| validate_release_id(t)).transpose()
}

fn write_previous(root: &Path, release_id: &str) -> Result<()> {
    let id = validate_release_id(release_id)?;
    let path = root.join(PREVIOUS_RELEASE_FILE);
    if lstat_opt(&path, "stat previous")?.is_some_and(|ft| ft.is_symlink()) {
        bail!("refusing to write {PREVIOUS_RELEASE_FILE}: target is a symlink");
    }
    sio(
        write_file_0600(&path, format!("{id}\n").as_bytes()),
        "write previous",
    )
}

fn atomic_swap_current(root: &Path, target_release: &str) -> Result<()> {
    let id = validate_release_id(target_release)?;
    let cur = root.join(CURRENT_LINK_NAME);
    if lstat_opt(&cur, "stat current")?.is_some_and(|ft| !ft.is_symlink()) {
        bail!("refusing atomic swap: existing current path is not a symlink");
    }
    let tmp = root.join(format!(
        "{CURRENT_LINK_NAME}.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let rel_target = PathBuf::from(RELEASES_DIR_NAME).join(&id);
    #[cfg(unix)]
    let res = sio(std::os::unix::fs::symlink(&rel_target, &tmp), "stage link")
        .and_then(|()| sio(fs::rename(&tmp, &cur), "swap current symlink"));
    #[cfg(not(unix))]
    let res: Result<()> = bail!("atomic symlink swap requires unix platform");
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn prune_releases(releases: &Path, prunable: &[String]) -> Result<Vec<String>> {
    let mut pruned = Vec::new();
    for rel_id in prunable {
        let id = validate_release_id(rel_id)?;
        let path = releases.join(&id);
        let Some(ft) = lstat_opt(&path, "stat pruned")? else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            bail_scrub!("refusing to prune symlink/non-dir '{id}'");
        }
        let canon = sio(fs::canonicalize(&path), "canonicalize pruned")?;
        if !canon.starts_with(releases) || canon.parent() != Some(releases) {
            bail_scrub!("refusing to prune escaping release '{id}'");
        }
        sio(fs::remove_dir_all(&canon), "prune release")?;
        pruned.push(id);
    }
    Ok(pruned)
}

pub fn inspect_release_root(root: &Path) -> Result<ReleaseRootSnapshot> {
    if fs::symlink_metadata(root).is_err() {
        return Ok(ReleaseRootSnapshot::default());
    }
    let rc = dir_canon(root, "release root")?;
    let (mut dirty_entries, mut checksum_errors) = (Vec::new(), Vec::new());
    for entry in fs::read_dir(&rc).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !matches!(
            name.as_str(),
            RELEASES_DIR_NAME | CURRENT_LINK_NAME | PREVIOUS_RELEASE_FILE
        ) {
            dirty_entries.push(redact_text(&format!("unexpected_root_entry:{name}")));
        }
    }
    let Ok((_, rels)) = open_dirs(&rc) else {
        dirty_entries.push("missing or invalid releases directory".to_string());
        dirty_entries.sort();
        return Ok(ReleaseRootSnapshot {
            root_exists: true,
            dirty_entries,
            ..Default::default()
        });
    };
    let (available_releases, rel_dirty) = list_releases_sorted(&rels)?;
    dirty_entries.extend(rel_dirty);
    let active_release = resolve_current(&rc, &rels)
        .map_err(|e| dirty_entries.push(redact_text(&e.to_string())))
        .ok()
        .flatten();
    let previous_release = read_previous(&rc)
        .map_err(|e| dirty_entries.push(redact_text(&e.to_string())))
        .ok()
        .flatten();
    let checksum_valid =
        active_release
            .as_deref()
            .is_some_and(|a| match verify_release_dir(&rels, a, None) {
                Ok((_, _, d)) => {
                    dirty_entries.extend(d);
                    true
                }
                Err(e) => {
                    checksum_errors.push(redact_text(&e.to_string()));
                    false
                }
            });
    let can_rollback = previous_release.as_deref().is_some_and(|p| {
        active_release.as_deref() != Some(p)
            && available_releases.iter().any(|r| r == p)
            && verify_release_dir(&rels, p, None).is_ok()
    });
    dirty_entries.sort();
    dirty_entries.dedup();
    let healthy = active_release.is_some() && checksum_valid && dirty_entries.is_empty();
    Ok(ReleaseRootSnapshot {
        root_exists: true,
        active_release,
        previous_release,
        available_releases,
        checksum_valid,
        checksum_errors,
        dirty_entries,
        can_rollback,
        healthy,
    })
}

pub fn plan_promote(root: &Path, req: &PromoteRequest) -> Result<PromotePlan> {
    let target = validate_release_id(&req.release_id)?;
    let (rc, rels) = open_dirs(root)?;
    let current = resolve_current(&rc, &rels)?;
    let prev_meta = read_previous(&rc).ok().flatten();
    let (avail, _) = list_releases_sorted(&rels)?;
    let (sha, files, dirty) =
        verify_release_dir(&rels, &target, req.expected_manifest_sha256.as_deref())?;
    let mut block_reasons = Vec::new();
    if req.active_count > 0 && !req.force {
        block_reasons.push(format!(
            "drain_gate_blocked: active_count={}",
            req.active_count
        ));
    }
    if !dirty.is_empty() {
        block_reasons.push(format!("release_dirty: {}", dirty.join(", ")));
    }
    let next_prev = current
        .as_deref()
        .filter(|c| *c != target.as_str())
        .or(prev_meta.as_deref());
    let keep: BTreeSet<&str> = [Some(target.as_str()), next_prev]
        .into_iter()
        .flatten()
        .collect();
    let prune_cnt = if req.keep_last_n == 0 {
        0
    } else {
        avail.len().saturating_sub(req.keep_last_n)
    };
    let prunable_releases = avail
        .iter()
        .take(prune_cnt)
        .filter(|r| !keep.contains(r.as_str()))
        .cloned()
        .collect();
    Ok(PromotePlan {
        target_release: target,
        current_release: current,
        manifest_sha256: sha,
        verified_files: files,
        prunable_releases,
        active_count: req.active_count,
        force: req.force,
        allowed: block_reasons.is_empty(),
        block_reasons,
    })
}

pub fn apply_promote(root: &Path, req: &PromoteRequest) -> Result<PromoteOutcome> {
    let plan = plan_promote(root, req)?;
    if !plan.allowed {
        bail_scrub!(
            "promote refused for '{}': {}",
            plan.target_release,
            plan.block_reasons.join("; ")
        );
    }
    let (rc, rels) = open_dirs_0700(root)?;
    let prev = plan
        .current_release
        .as_deref()
        .filter(|c| *c != plan.target_release.as_str())
        .map(str::to_string);
    if let Some(ref p) = prev {
        write_previous(&rc, p)?;
    }
    atomic_swap_current(&rc, &plan.target_release)?;
    let pruned_releases = prune_releases(&rels, &plan.prunable_releases)?;
    Ok(PromoteOutcome {
        previous_release: prev.or_else(|| read_previous(&rc).ok().flatten()),
        active_release: plan.target_release,
        manifest_sha256: plan.manifest_sha256,
        verified_files: plan.verified_files,
        pruned_releases,
    })
}

pub fn rollback(root: &Path, req: &RollbackRequest) -> Result<RollbackOutcome> {
    if req.active_count > 0 && !req.force {
        bail_scrub!(
            "rollback refused: drain_gate_blocked active={}",
            req.active_count
        );
    }
    let (rc, rels) = open_dirs_0700(root)?;
    let prev_id = read_previous(&rc)?
        .ok_or_else(|| anyhow::anyhow!("rollback refused: missing {PREVIOUS_RELEASE_FILE}"))?;
    let cur_id = resolve_current(&rc, &rels)?;
    if cur_id.as_deref() == Some(prev_id.as_str()) {
        bail_scrub!("rollback refused: '{prev_id}' is already active");
    }
    let (manifest_sha256, verified_files, dirty) = verify_release_dir(&rels, &prev_id, None)?;
    if !dirty.is_empty() {
        bail_scrub!("rollback refused: '{prev_id}' dirty: {}", dirty.join(", "));
    }
    atomic_swap_current(&rc, &prev_id)?;
    if let Some(ref from_id) = cur_id {
        write_previous(&rc, from_id)?;
    }
    Ok(RollbackOutcome {
        rolled_back_from: cur_id,
        active_release: prev_id,
        manifest_sha256,
        verified_files,
    })
}

pub fn project_readonly_snapshot(root: &Path, active_streams: usize) -> ReleaseSupervisorSnapshot {
    let (root_snap, error) = match inspect_release_root(root) {
        Ok(s) => (s, None),
        Err(e) => (
            ReleaseRootSnapshot {
                root_exists: fs::symlink_metadata(root).is_ok(),
                ..Default::default()
            },
            Some(redact_text(&e.to_string())),
        ),
    };
    ReleaseSupervisorSnapshot {
        root: root_snap,
        active_streams,
        drain_ready: active_streams == 0,
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardo_core::crypto::verify_mode_0600;
    use std::sync::Arc;

    fn create_release(root: &Path, version: &str, files: &[(&str, &[u8])]) -> String {
        let rel_dir = root.join(RELEASES_DIR_NAME).join(version);
        fs::create_dir_all(&rel_dir).unwrap();
        let mut sums = String::new();
        for (rel_path, content) in files {
            let full = rel_dir.join(rel_path);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&full, content).unwrap();
            let digest = sha256_hex(content);
            sums.push_str(&format!("{digest}  {rel_path}\n"));
        }
        fs::write(rel_dir.join(SHA256SUMS_FILE), sums.as_bytes()).unwrap();
        sha256_hex(sums.as_bytes())
    }

    #[test]
    fn promote_rollback_roundtrip_permissions_and_keep_n_pruning() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("runtime");
        fs::create_dir_all(root.join(RELEASES_DIR_NAME)).unwrap();

        let m1 = create_release(&root, "v1.0.0", &[("bin/service", b"binary-v1")]);
        let m2 = create_release(&root, "v1.1.0", &[("bin/service", b"binary-v2")]);
        let m3 = create_release(&root, "v1.2.0", &[("bin/service", b"binary-v3")]);
        let m4 = create_release(&root, "v1.3.0", &[("bin/service", b"binary-v4")]);

        let out1 = apply_promote(
            &root,
            &PromoteRequest {
                release_id: "v1.0.0".to_string(),
                active_count: 0,
                force: false,
                keep_last_n: 4,
                expected_manifest_sha256: Some(m1),
            },
        )
        .unwrap();
        assert_eq!(out1.active_release, "v1.0.0");
        assert_eq!(out1.previous_release, None);
        assert!(
            rollback(
                &root,
                &RollbackRequest {
                    active_count: 0,
                    force: false
                }
            )
            .is_err()
        );

        for (ver, sha, keep) in [("v1.1.0", m2, 4), ("v1.2.0", m3, 4)] {
            apply_promote(
                &root,
                &PromoteRequest {
                    release_id: ver.to_string(),
                    active_count: 0,
                    force: false,
                    keep_last_n: keep,
                    expected_manifest_sha256: Some(sha),
                },
            )
            .unwrap();
        }
        let out4 = apply_promote(
            &root,
            &PromoteRequest {
                release_id: "v1.3.0".to_string(),
                active_count: 0,
                force: false,
                keep_last_n: 2,
                expected_manifest_sha256: Some(m4),
            },
        )
        .unwrap();
        assert_eq!(out4.active_release, "v1.3.0");
        assert_eq!(out4.previous_release.as_deref(), Some("v1.2.0"));
        assert_eq!(out4.pruned_releases, vec!["v1.0.0", "v1.1.0"]);
        assert!(!root.join(RELEASES_DIR_NAME).join("v1.0.0").exists());
        assert!(!root.join(RELEASES_DIR_NAME).join("v1.1.0").exists());

        verify_mode_0600(&root.join(PREVIOUS_RELEASE_FILE)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&root).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(root.join(RELEASES_DIR_NAME))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }

        let snap = inspect_release_root(&root).unwrap();
        assert!(snap.healthy && snap.can_rollback && snap.checksum_valid);
        assert_eq!(snap.active_release.as_deref(), Some("v1.3.0"));
        assert_eq!(snap.previous_release.as_deref(), Some("v1.2.0"));

        let rb = rollback(
            &root,
            &RollbackRequest {
                active_count: 0,
                force: false,
            },
        )
        .unwrap();
        assert_eq!(rb.rolled_back_from.as_deref(), Some("v1.3.0"));
        assert_eq!(rb.active_release, "v1.2.0");

        let snap_after = inspect_release_root(&root).unwrap();
        assert_eq!(snap_after.active_release.as_deref(), Some("v1.2.0"));
        assert_eq!(snap_after.previous_release.as_deref(), Some("v1.3.0"));
        assert!(snap_after.healthy);
    }

    #[test]
    fn tampered_sha256_and_dirty_drift_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("runtime");
        fs::create_dir_all(root.join(RELEASES_DIR_NAME)).unwrap();

        create_release(&root, "v1.0.0", &[("app.bin", b"good-v1")]);
        apply_promote(
            &root,
            &PromoteRequest {
                release_id: "v1.0.0".to_string(),
                active_count: 0,
                force: false,
                keep_last_n: 3,
                expected_manifest_sha256: None,
            },
        )
        .unwrap();

        create_release(&root, "v2.0.0", &[("app.bin", b"good-v2")]);
        fs::write(
            root.join(RELEASES_DIR_NAME).join("v2.0.0").join("app.bin"),
            b"tampered-v2",
        )
        .unwrap();

        let err = apply_promote(
            &root,
            &PromoteRequest {
                release_id: "v2.0.0".to_string(),
                active_count: 0,
                force: false,
                keep_last_n: 3,
                expected_manifest_sha256: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"));
        assert_eq!(
            inspect_release_root(&root)
                .unwrap()
                .active_release
                .as_deref(),
            Some("v1.0.0")
        );

        fs::write(
            root.join(RELEASES_DIR_NAME)
                .join("v1.0.0")
                .join("untracked.tmp"),
            b"drift",
        )
        .unwrap();
        let dirty_snap = inspect_release_root(&root).unwrap();
        assert!(!dirty_snap.healthy);
        assert!(
            dirty_snap
                .dirty_entries
                .iter()
                .any(|d| d.contains("untracked.tmp"))
        );
    }

    #[test]
    fn active_drain_gate_refuses_promote_and_rollback_unless_forced() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("runtime");
        fs::create_dir_all(root.join(RELEASES_DIR_NAME)).unwrap();
        create_release(&root, "v1.0.0", &[("app.bin", b"v1")]);
        create_release(&root, "v2.0.0", &[("app.bin", b"v2")]);

        apply_promote(
            &root,
            &PromoteRequest {
                release_id: "v1.0.0".to_string(),
                active_count: 0,
                force: false,
                keep_last_n: 3,
                expected_manifest_sha256: None,
            },
        )
        .unwrap();

        let blocked_plan = plan_promote(
            &root,
            &PromoteRequest {
                release_id: "v2.0.0".to_string(),
                active_count: 3,
                force: false,
                keep_last_n: 3,
                expected_manifest_sha256: None,
            },
        )
        .unwrap();
        assert!(!blocked_plan.allowed);
        assert!(
            blocked_plan
                .block_reasons
                .iter()
                .any(|r| r.contains("drain_gate_blocked"))
        );

        let blocked_apply = apply_promote(
            &root,
            &PromoteRequest {
                release_id: "v2.0.0".to_string(),
                active_count: 3,
                force: false,
                keep_last_n: 3,
                expected_manifest_sha256: None,
            },
        )
        .unwrap_err();
        assert!(blocked_apply.to_string().contains("drain_gate_blocked"));
        assert_eq!(
            inspect_release_root(&root)
                .unwrap()
                .active_release
                .as_deref(),
            Some("v1.0.0")
        );

        apply_promote(
            &root,
            &PromoteRequest {
                release_id: "v2.0.0".to_string(),
                active_count: 3,
                force: true,
                keep_last_n: 3,
                expected_manifest_sha256: None,
            },
        )
        .unwrap();
        assert_eq!(
            inspect_release_root(&root)
                .unwrap()
                .active_release
                .as_deref(),
            Some("v2.0.0")
        );

        let blocked_rb = rollback(
            &root,
            &RollbackRequest {
                active_count: 2,
                force: false,
            },
        )
        .unwrap_err();
        assert!(blocked_rb.to_string().contains("drain_gate_blocked"));
        let forced_rb = rollback(
            &root,
            &RollbackRequest {
                active_count: 2,
                force: true,
            },
        )
        .unwrap();
        assert_eq!(forced_rb.active_release, "v1.0.0");
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_attacks_are_rejected_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("escape.bin"), b"outside-payload").unwrap();

        let root = tmp.path().join("runtime");
        fs::create_dir_all(root.join(RELEASES_DIR_NAME)).unwrap();

        std::os::unix::fs::symlink(&outside, root.join(RELEASES_DIR_NAME).join("v9.0.0")).unwrap();
        let err_rel = plan_promote(
            &root,
            &PromoteRequest {
                release_id: "v9.0.0".to_string(),
                active_count: 0,
                force: false,
                keep_last_n: 3,
                expected_manifest_sha256: None,
            },
        )
        .unwrap_err();
        assert!(err_rel.to_string().contains("symlink escape rejected"));

        let v2_dir = root.join(RELEASES_DIR_NAME).join("v2.0.0");
        fs::create_dir_all(&v2_dir).unwrap();
        std::os::unix::fs::symlink(outside.join("escape.bin"), v2_dir.join("escape.bin")).unwrap();
        let digest = sha256_hex(b"outside-payload");
        fs::write(
            v2_dir.join(SHA256SUMS_FILE),
            format!("{digest}  escape.bin\n"),
        )
        .unwrap();
        let err_art = apply_promote(
            &root,
            &PromoteRequest {
                release_id: "v2.0.0".to_string(),
                active_count: 0,
                force: false,
                keep_last_n: 3,
                expected_manifest_sha256: None,
            },
        )
        .unwrap_err();
        assert!(err_art.to_string().contains("symlink escape rejected"));

        std::os::unix::fs::symlink(&outside, root.join(CURRENT_LINK_NAME)).unwrap();
        let snap = inspect_release_root(&root).unwrap();
        assert_eq!(snap.active_release, None);
        assert!(
            snap.dirty_entries
                .iter()
                .any(|d| d.contains("current symlink escapes"))
        );

        let _ = fs::remove_file(root.join(CURRENT_LINK_NAME));
        let fake_prev = outside.join("prev.txt");
        fs::write(&fake_prev, "v1.0.0\n").unwrap();
        std::os::unix::fs::symlink(&fake_prev, root.join(PREVIOUS_RELEASE_FILE)).unwrap();
        let err_prev = rollback(
            &root,
            &RollbackRequest {
                active_count: 0,
                force: false,
            },
        )
        .unwrap_err();
        assert!(err_prev.to_string().contains("symlink escape rejected"));
    }

    #[test]
    fn errors_and_snapshots_redact_embedded_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("runtime");
        fs::create_dir_all(root.join(RELEASES_DIR_NAME)).unwrap();

        let fake_tok = ["ghp", "_", "1234567890abcdefghij1234"].concat();
        let err = validate_release_id(&format!("bad/{fake_tok}"))
            .unwrap_err()
            .to_string();
        assert!(!err.contains(&fake_tok));

        let fake_email = ["operator", "cardo.example"].join("@");
        fs::write(root.join(format!("drift_{fake_email}.txt")), b"x").unwrap();
        let snap = project_readonly_snapshot(&root, 1);
        assert!(!snap.drain_ready);
        assert!(
            snap.root
                .dirty_entries
                .iter()
                .all(|e| !e.contains(&fake_email))
        );
        assert!(
            snap.root
                .dirty_entries
                .iter()
                .any(|e| e.contains("[REDACTED"))
        );
    }

    #[test]
    fn concurrent_readonly_snapshot_projection_is_deterministic_and_non_mutating() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Arc::new(tmp.path().join("runtime"));
        fs::create_dir_all(root.join(RELEASES_DIR_NAME)).unwrap();
        create_release(&root, "v1.0.0", &[("svc", b"immutable-payload")]);
        apply_promote(
            &root,
            &PromoteRequest {
                release_id: "v1.0.0".to_string(),
                active_count: 0,
                force: false,
                keep_last_n: 3,
                expected_manifest_sha256: None,
            },
        )
        .unwrap();

        let mut handles = Vec::new();
        for idx in 0..8 {
            let root_clone = Arc::clone(&root);
            handles.push(std::thread::spawn(move || {
                project_readonly_snapshot(&root_clone, idx % 2)
            }));
        }
        for (idx, h) in handles.into_iter().enumerate() {
            let snap = h.join().unwrap();
            assert!(snap.root.root_exists && snap.root.healthy);
            assert_eq!(snap.root.active_release.as_deref(), Some("v1.0.0"));
            assert_eq!(snap.drain_ready, idx % 2 == 0);
        }
    }
}
