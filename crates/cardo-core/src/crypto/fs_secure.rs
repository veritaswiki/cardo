use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

const IO_BUF_BYTES: usize = 64 * 1024;

pub fn sha256_file(path: &Path) -> Result<(String, u64)> {
    let mut file = File::open(path)
        .with_context(|| format!("failed to open {} for sha256", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed reading {}", path.display()))?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
        total = total.saturating_add(n as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

pub fn ensure_dir_0700(path: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        bail!(
            "refusing to enforce 0700 on symlink directory {}",
            path.display()
        );
    }
    std::fs::create_dir_all(path)
        .with_context(|| format!("failed creating directory {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed setting 0700 permissions on {}", path.display()))?;
    }
    Ok(())
}

pub fn set_file_0600(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("failed reading metadata for {}", path.display()))?;
        if meta.file_type().is_symlink() {
            bail!("refusing to enforce 0600 on symlink {}", path.display());
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed enforcing 0600 on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub fn atomic_write_file_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("file path '{}' has no parent directory", path.display()))?;
    let effective_parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        if !parent.exists() {
            ensure_dir_0700(parent)?;
        }
        parent
    };

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid file name in '{}'", path.display()))?;
    let tmp_path = effective_parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));

    let write_res = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode & 0o777);
        }
        let mut file = opts
            .open(&tmp_path)
            .with_context(|| format!("failed creating temp file {}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))
                .with_context(|| {
                    format!(
                        "failed enforcing mode {:04o} on {}",
                        mode & 0o777,
                        tmp_path.display()
                    )
                })?;
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
        }
        file.write_all(bytes)
            .with_context(|| format!("failed writing {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed fsyncing {}", tmp_path.display()))?;
        std::fs::rename(&tmp_path, path)
            .with_context(|| format!("failed committing {}", path.display()))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

pub fn write_file_0600(path: &Path, data: &[u8]) -> Result<()> {
    atomic_write_file_mode(path, data, 0o600)
}

pub fn verify_mode_0600(path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed stat on {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.file_type().is_symlink() {
            bail!("refusing to verify mode 0600 on symlink {}", path.display());
        }
        let mode = meta.permissions().mode() & 0o7777;
        if mode & 0o7077 != 0 {
            bail!(
                "file '{}' has overly permissive mode {:04o}; expected 0600 (no group/other/special access)",
                path.display(),
                mode
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
    }
    Ok(())
}
