use anyhow::{Result, bail};
#[cfg(test)]
pub(crate) use cardo_core::anomaly::TRUNCATED_SUFFIX;
pub(crate) use cardo_core::anomaly::{
    scrub_and_bound, truncate_utf8_bounded as truncate_log_message, utf8_floor_boundary,
};
use cardo_core::model::{ProbeLogRecord, Severity};
use cardo_core::redact::scrub_text;
use chrono::Utc;
use std::fs;
use std::path::Path;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};

pub(crate) const MAX_TAIL_BYTES_PER_TICK: usize = 64 * 1024;
pub(crate) const MAX_LOG_LINE_BYTES: usize = 4096;

pub(crate) fn build_redacted_log_record(
    service: &str,
    raw_line: &str,
    max_bytes: usize,
) -> ProbeLogRecord {
    let clean = scrub_text(raw_line);
    let severity = Severity::infer_from_log_line(&clean);
    let message = truncate_log_message(&clean, max_bytes);
    ProbeLogRecord {
        ts: Utc::now(),
        service: service.to_string(),
        severity,
        message,
    }
}

pub(crate) fn file_inode(meta: &fs::Metadata) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

pub(crate) async fn inspect_regular_file(path: &Path) -> Result<(fs::Metadata, Option<u64>)> {
    let meta = tokio::fs::symlink_metadata(path).await?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        bail!("refusing to read symlink or non-regular file");
    }
    let inode = file_inode(&meta);
    Ok((meta, inode))
}

pub(crate) async fn open_regular_file_verified(
    path: &Path,
    expected_meta: &fs::Metadata,
) -> Result<File> {
    let file = File::open(path).await?;
    let fmeta = file.metadata().await?;
    if !fmeta.is_file() {
        bail!("opened target is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != expected_meta.dev() || fmeta.ino() != expected_meta.ino() {
            bail!("target file identity changed during open");
        }
    }
    #[cfg(not(unix))]
    {
        let _ = expected_meta;
    }
    Ok(file)
}

pub(crate) async fn read_bounded_from_offset(
    file: &mut File,
    offset: u64,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if max_bytes == 0 {
        return Ok(Vec::new());
    }
    file.seek(SeekFrom::Start(offset)).await?;
    let mut buf = vec![0u8; max_bytes];
    let mut total_read = 0usize;
    while total_read < max_bytes {
        let Some(dst) = buf.get_mut(total_read..) else {
            break;
        };
        let n = file.read(dst).await?;
        if n == 0 {
            break;
        }
        total_read += n;
    }
    buf.truncate(total_read);
    Ok(buf)
}

pub(crate) async fn read_file_tail_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool)> {
    let (meta, _) = inspect_regular_file(path).await?;
    let file_len = meta.len();
    let cap = max_bytes.max(1);
    let truncated = file_len > cap as u64;
    let start_offset = file_len.saturating_sub(cap as u64);
    let to_read = file_len.saturating_sub(start_offset).min(cap as u64) as usize;
    let mut file = open_regular_file_verified(path, &meta).await?;
    let bytes = read_bounded_from_offset(&mut file, start_offset, to_read).await?;
    Ok((bytes, truncated))
}
