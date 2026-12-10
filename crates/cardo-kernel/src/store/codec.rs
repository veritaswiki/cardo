use super::{DEFAULT_WORKSPACE_ID, MAX_STORE_QUERY_LIMIT};
use chrono::{DateTime, Datelike, SecondsFormat, Timelike, Utc};
use std::borrow::Cow;

pub(crate) fn clamp_store_limit(limit: usize) -> i64 {
    limit.clamp(1, MAX_STORE_QUERY_LIMIT) as i64
}

pub(crate) fn normalize_workspace_id(ws: Option<&str>) -> &str {
    ws.map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_WORKSPACE_ID)
}

pub(crate) fn format_utc_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Millis, true)
}

#[inline]
fn write_2digits(buf: &mut [u8; 24], pos: usize, val: u32) {
    if let Some(slot) = buf.get_mut(pos) {
        *slot = b'0' + ((val / 10) % 10) as u8;
    }
    if let Some(slot) = buf.get_mut(pos + 1) {
        *slot = b'0' + (val % 10) as u8;
    }
}

#[inline]
fn format_utc_ts_buf(ts: DateTime<Utc>, buf: &mut [u8; 24]) -> Option<&str> {
    let year = ts.year();
    if !(0..=9999).contains(&year) {
        return None;
    }
    let y = year as u32;
    let ms = ts.timestamp_subsec_millis().min(999);
    buf[0] = b'0' + (y / 1000) as u8;
    buf[1] = b'0' + ((y / 100) % 10) as u8;
    buf[2] = b'0' + ((y / 10) % 10) as u8;
    buf[3] = b'0' + (y % 10) as u8;
    buf[4] = b'-';
    write_2digits(buf, 5, ts.month());
    buf[7] = b'-';
    write_2digits(buf, 8, ts.day());
    buf[10] = b'T';
    write_2digits(buf, 11, ts.hour());
    buf[13] = b':';
    write_2digits(buf, 14, ts.minute());
    buf[16] = b':';
    write_2digits(buf, 17, ts.second());
    buf[19] = b'.';
    buf[20] = b'0' + (ms / 100) as u8;
    buf[21] = b'0' + ((ms / 10) % 10) as u8;
    buf[22] = b'0' + (ms % 10) as u8;
    buf[23] = b'Z';
    std::str::from_utf8(buf).ok()
}

#[inline]
pub(crate) fn format_utc_ts_cow<'a>(ts: DateTime<Utc>, buf: &'a mut [u8; 24]) -> Cow<'a, str> {
    match format_utc_ts_buf(ts, buf) {
        Some(s) => Cow::Borrowed(s),
        None => Cow::Owned(format_utc_ts(ts)),
    }
}

pub(crate) fn parse_utc_ts(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

pub(crate) fn escape_like_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '%' => out.push_str("\\%"),
            '_' => out.push_str("\\_"),
            other => out.push(other),
        }
    }
    out
}
