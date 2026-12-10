use crate::bounded::{
    MAX_TAIL_BYTES_PER_TICK, inspect_regular_file, open_regular_file_verified,
    read_bounded_from_offset, utf8_floor_boundary,
};
use anyhow::Result;
use std::path::Path;

pub(super) const MAX_LINES_PER_FILE_PER_TICK: usize = 200;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileCursor {
    pub(super) offset: u64,
    pub(super) inode: Option<u64>,
}

pub(super) fn extract_bounded_lines(buf: &[u8], max_lines: usize) -> (Vec<String>, usize) {
    if buf.is_empty() || max_lines == 0 {
        return (Vec::new(), 0);
    }

    let mut lines = Vec::new();
    let mut pos = 0usize;
    let mut consumed = 0usize;
    while pos < buf.len() && lines.len() < max_lines {
        let Some(remaining) = buf.get(pos..) else {
            break;
        };
        let Some(rel_nl) = remaining.iter().position(|&b| b == b'\n') else {
            break;
        };
        let line_end = pos.saturating_add(rel_nl);
        let Some(raw_line) = buf.get(pos..line_end) else {
            break;
        };
        let line_str = String::from_utf8_lossy(raw_line);
        let trimmed = line_str.trim();
        if !trimmed.is_empty() {
            lines.push(trimmed.to_string());
        }
        pos = line_end.saturating_add(1);
        consumed = pos;
    }

    if consumed == 0 && buf.len() == MAX_TAIL_BYTES_PER_TICK {
        let valid_len = utf8_floor_boundary(buf);
        if let Some(prefix) = buf.get(..valid_len)
            && !prefix.is_empty()
        {
            let line_str = String::from_utf8_lossy(prefix);
            let trimmed = line_str.trim();
            if !trimmed.is_empty() {
                lines.push(trimmed.to_string());
            }
            consumed = valid_len;
        }
    }

    (lines, consumed)
}

pub(super) async fn read_new_lines_staged(
    cursor: Option<FileCursor>,
    path: &Path,
    max_lines: usize,
) -> Result<(Vec<String>, FileCursor)> {
    let (meta, inode) = inspect_regular_file(path).await?;
    let file_len = meta.len();

    let mut cursor = cursor.unwrap_or_default();
    if cursor.inode != inode || file_len < cursor.offset {
        cursor.offset = 0;
        cursor.inode = inode;
    }
    if file_len == cursor.offset || max_lines == 0 {
        return Ok((Vec::new(), cursor));
    }

    let to_read = file_len
        .saturating_sub(cursor.offset)
        .min(MAX_TAIL_BYTES_PER_TICK as u64) as usize;
    let mut file = open_regular_file_verified(path, &meta).await?;
    let buf = read_bounded_from_offset(&mut file, cursor.offset, to_read).await?;
    let (lines, consumed) = extract_bounded_lines(&buf, max_lines);

    cursor.offset = cursor.offset.saturating_add(consumed as u64);
    Ok((lines, cursor))
}
