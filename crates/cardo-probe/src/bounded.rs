use anyhow::{Result, bail};
use cardo_core::model::{ProbeLogRecord, Severity};
use cardo_core::redact::scrub_text;
use chrono::Utc;
use std::fs;
use std::path::Path;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};

pub(crate) const MAX_TAIL_BYTES_PER_TICK: usize = 64 * 1024;
pub(crate) const MAX_LOG_LINE_BYTES: usize = 4096;
pub(crate) const TRUNCATED_SUFFIX: &str = "...[truncated]";

pub(crate) fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut idx = max_bytes.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

pub(crate) fn truncate_log_message(msg: &str, max_bytes: usize) -> String {
    if msg.len() <= max_bytes {
        return msg.to_string();
    }
    if max_bytes <= TRUNCATED_SUFFIX.len() {
        let cut = floor_char_boundary(msg, max_bytes);
        return msg.get(..cut).unwrap_or_default().to_string();
    }
    let prefix_budget = max_bytes.saturating_sub(TRUNCATED_SUFFIX.len());
    let cut = floor_char_boundary(msg, prefix_budget);
    let mut out = String::with_capacity(cut.saturating_add(TRUNCATED_SUFFIX.len()));
    out.push_str(msg.get(..cut).unwrap_or_default());
    out.push_str(TRUNCATED_SUFFIX);
    out
}

pub(crate) fn scrub_and_bound(raw: &str, max_bytes: usize) -> String {
    let clean = scrub_text(raw);
    truncate_log_message(&clean, max_bytes)
}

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

pub(crate) fn utf8_floor_boundary(buf: &[u8]) -> usize {
    match std::str::from_utf8(buf) {
        Ok(_) => buf.len(),
        Err(err) => {
            if err.error_len().is_none() {
                err.valid_up_to()
            } else {
                let mut end = buf.len();
                let mut back = 0usize;
                while end > 0
                    && back < 3
                    && buf
                        .get(end.saturating_sub(1))
                        .copied()
                        .is_some_and(|b| (b & 0b1100_0000) == 0b1000_0000)
                {
                    end -= 1;
                    back += 1;
                }
                if end > 0
                    && let Some(lead) = buf.get(end.saturating_sub(1)).copied()
                    && (lead & 0b1100_0000) == 0b1100_0000
                {
                    let expected_len = if lead & 0b1111_1000 == 0b1111_0000 {
                        4
                    } else if lead & 0b1111_0000 == 0b1110_0000 {
                        3
                    } else if lead & 0b1110_0000 == 0b1100_0000 {
                        2
                    } else {
                        1
                    };
                    if buf.len().saturating_sub(end.saturating_sub(1)) < expected_len {
                        end -= 1;
                    } else {
                        return buf.len();
                    }
                }
                if end == 0 { buf.len() } else { end }
            }
        }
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
