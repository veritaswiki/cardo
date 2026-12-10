use crate::crypto::atomic_write_file_mode;
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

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

pub(super) fn temp_sibling_for(target: &Path, label: &str) -> Result<PathBuf> {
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

pub(in crate::update) fn write_staged_executable(dest: &Path, bytes: &[u8]) -> Result<()> {
    atomic_write_file_mode(dest, bytes, 0o700)
}

fn ensure_regular_non_symlink(path: &Path, role: &str) -> Result<()> {
    let meta = std::fs::symlink_metadata(path) // ASYNC-SYNC-OK: sync helper inspecting binary path metadata
        .with_context(|| format!("failed reading metadata for {role} {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("refusing non-regular {role} path '{}'", path.display());
    }
    Ok(())
}

fn atomic_replace_from(src: &Path, dst: &Path) -> Result<()> {
    ensure_regular_non_symlink(src, "source binary")?;
    let bytes =
        std::fs::read(src) // ASYNC-SYNC-OK: sync helper for atomic binary staging/swap
            .with_context(|| format!("failed reading source binary {}", src.display()))?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(dst) // ASYNC-SYNC-OK: sync helper reading target permissions before swap
            .ok()
            .filter(|m| m.file_type().is_file())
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

pub(super) fn resolve_target_bin(explicit: Option<&Path>) -> Result<PathBuf> {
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

pub(super) struct StagedCleanupGuard(pub(super) PathBuf);

impl Drop for StagedCleanupGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0); // ASYNC-SYNC-OK: synchronous Drop cleanup of staged temp file
    }
}
