use crate::model::Severity;
use crate::redact::scrub_text;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

pub const DEFAULT_MAX_ANOMALY_CLUSTERS: usize = 32;
pub const MAX_ANOMALY_CLUSTERS_CAP: usize = 128;
pub const DEFAULT_MAX_RING_ENTRIES: usize = 32;
pub const MAX_RING_ENTRIES_CAP: usize = 256;
pub const DEFAULT_MAX_FINGERPRINT_BYTES: usize = 160;
pub const DEFAULT_MAX_EXCERPT_BYTES: usize = 512;
pub const MAX_EXCERPT_BYTES_CAP: usize = 4096;
pub const MAX_FIELD_BYTES: usize = 128;
pub const MAX_INGEST_FRAME_BYTES: usize = 64 * 1024;
pub const TRUNCATED_SUFFIX: &str = "...[truncated]";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AnomalyCluster {
    pub fingerprint: String,
    pub service: String,
    pub severity: Severity,
    pub pattern: String,
    pub sample: String,
    pub count: u64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AnomalyRollupSummary {
    pub total_ingested: u64,
    pub anomaly_events: u64,
    pub dropped_clusters: u64,
    pub active_clusters: usize,
    pub ring_len: usize,
    pub ring_capacity: usize,
    #[serde(default)]
    pub clusters: Vec<AnomalyCluster>,
}

pub fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut idx = max_bytes.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

pub fn truncate_utf8_bounded(msg: &str, max_bytes: usize) -> String {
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

pub fn utf8_floor_boundary(buf: &[u8]) -> usize {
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

pub fn scrub_and_bound(raw: &str, max_bytes: usize) -> String {
    let pre_cut = floor_char_boundary(raw, MAX_INGEST_FRAME_BYTES);
    let pre = raw.get(..pre_cut).unwrap_or_default();
    let clean = scrub_text(pre);
    truncate_utf8_bounded(&clean, max_bytes)
}

fn is_uuid_like(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_iso_timestamp_like(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() >= 10
        && bytes.get(4) == Some(&b'-')
        && bytes.get(7) == Some(&b'-')
        && bytes
            .get(..4)
            .is_some_and(|s| s.iter().all(u8::is_ascii_digit))
        && bytes
            .get(5..7)
            .is_some_and(|s| s.iter().all(u8::is_ascii_digit))
        && bytes
            .get(8..10)
            .is_some_and(|s| s.iter().all(u8::is_ascii_digit))
}

fn is_ipv4_like(token: &str) -> bool {
    let mut parts = 0usize;
    for part in token.split('.') {
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        parts += 1;
    }
    parts == 4
}

fn is_hex_id_like(token: &str) -> bool {
    if let Some(rest) = token.strip_prefix("0x") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit());
    }
    token.len() >= 8
        && token.bytes().all(|b| b.is_ascii_hexdigit())
        && token.bytes().any(|b| b.is_ascii_digit())
}

fn is_numeric_or_duration(token: &str) -> bool {
    let trimmed =
        token.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | ':'));
    if trimmed.is_empty() {
        return false;
    }
    let core = trimmed
        .strip_suffix("ms")
        .or_else(|| trimmed.strip_suffix("us"))
        .or_else(|| trimmed.strip_suffix("ns"))
        .or_else(|| trimmed.strip_suffix("kb"))
        .or_else(|| trimmed.strip_suffix("mb"))
        .or_else(|| trimmed.strip_suffix("gb"))
        .or_else(|| trimmed.strip_suffix("s"))
        .or_else(|| trimmed.strip_suffix('%'))
        .unwrap_or(trimmed);
    if core.is_empty() {
        return false;
    }
    let mut has_digit = false;
    for b in core.bytes() {
        if b.is_ascii_digit() {
            has_digit = true;
        } else if !matches!(b, b'.' | b'-' | b'+') {
            return false;
        }
    }
    has_digit
}

fn normalize_single_token(token: &str) -> String {
    let lower = token.to_ascii_lowercase();
    if lower.contains("[redacted") {
        return lower;
    }
    if let Some((k, v)) = lower.split_once('=')
        && !k.is_empty()
        && !v.is_empty()
    {
        return format!("{k}={}", normalize_value_atom(v));
    }
    normalize_value_atom(&lower)
}

fn normalize_value_atom(atom: &str) -> String {
    let trimmed = atom.trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '(' | ')'));
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains("[redacted") {
        return trimmed.to_string();
    }
    if is_uuid_like(trimmed) {
        return "<id>".to_string();
    }
    if is_iso_timestamp_like(trimmed) {
        return "<ts>".to_string();
    }
    if is_ipv4_like(trimmed) {
        return "<ip>".to_string();
    }
    if let Some((host, port)) = trimmed.rsplit_once(':')
        && is_ipv4_like(host)
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return "<ip>:<num>".to_string();
    }
    if is_hex_id_like(trimmed) {
        return "<hex>".to_string();
    }
    if is_numeric_or_duration(trimmed) {
        return "<num>".to_string();
    }
    trimmed.to_string()
}

pub fn normalize_error_fingerprint(raw: &str, max_bytes: usize) -> String {
    let cap = max_bytes.clamp(16, MAX_EXCERPT_BYTES_CAP);
    let pre_cut = floor_char_boundary(raw, MAX_INGEST_FRAME_BYTES);
    let pre = raw.get(..pre_cut).unwrap_or_default();
    let clean = scrub_text(pre);

    let mut normalized = String::with_capacity(clean.len().min(cap));
    for token in clean.split_whitespace() {
        let piece = normalize_single_token(token);
        if piece.is_empty() {
            continue;
        }
        if !normalized.is_empty() {
            normalized.push(' ');
        }
        normalized.push_str(&piece);
        if normalized.len() >= cap.saturating_add(TRUNCATED_SUFFIX.len()) {
            break;
        }
    }
    truncate_utf8_bounded(normalized.trim(), cap)
}

pub fn fingerprint_id(service: &str, severity: Severity, pattern: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for chunk in [
        service.as_bytes(),
        &[0x1f],
        severity.as_str().as_bytes(),
        &[0x1f],
        pattern.as_bytes(),
    ] {
        for &b in chunk {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    format!("{hash:016x}")
}

#[derive(Debug, Clone)]
pub struct BoundedAnomalyRollup {
    max_clusters: usize,
    max_ring_entries: usize,
    max_excerpt_bytes: usize,
    max_fingerprint_bytes: usize,
    total_ingested: u64,
    anomaly_events: u64,
    dropped_clusters: u64,
    ring: VecDeque<String>,
    clusters: BTreeMap<String, AnomalyCluster>,
}

impl BoundedAnomalyRollup {
    pub fn new(max_clusters: usize, max_ring_entries: usize, max_excerpt_bytes: usize) -> Self {
        let clamped_clusters = max_clusters.clamp(1, MAX_ANOMALY_CLUSTERS_CAP);
        let clamped_ring = max_ring_entries.clamp(1, MAX_RING_ENTRIES_CAP);
        let clamped_excerpt = max_excerpt_bytes.clamp(32, MAX_EXCERPT_BYTES_CAP);
        Self {
            max_clusters: clamped_clusters,
            max_ring_entries: clamped_ring,
            max_excerpt_bytes: clamped_excerpt,
            max_fingerprint_bytes: DEFAULT_MAX_FINGERPRINT_BYTES.min(clamped_excerpt),
            total_ingested: 0,
            anomaly_events: 0,
            dropped_clusters: 0,
            ring: VecDeque::with_capacity(clamped_ring),
            clusters: BTreeMap::new(),
        }
    }

    pub fn from_state(
        max_clusters: usize,
        max_ring_entries: usize,
        max_excerpt_bytes: usize,
        total_ingested: u64,
        anomaly_events: u64,
        dropped_clusters: u64,
        existing_clusters: &[AnomalyCluster],
    ) -> Self {
        let mut rollup = Self::new(max_clusters, max_ring_entries, max_excerpt_bytes);
        rollup.total_ingested = total_ingested;
        rollup.anomaly_events = anomaly_events;
        rollup.dropped_clusters = dropped_clusters;
        for cluster in existing_clusters.iter().take(rollup.max_clusters) {
            rollup
                .clusters
                .insert(cluster.fingerprint.clone(), cluster.clone());
        }
        rollup
    }

    pub fn ingest(&mut self, service: &str, raw_line: &str, ts: DateTime<Utc>) -> Severity {
        self.ingest_with_severity(service, raw_line, Severity::Ok, ts)
    }

    pub fn ingest_with_severity(
        &mut self,
        service: &str,
        raw_line: &str,
        explicit_severity: Severity,
        ts: DateTime<Utc>,
    ) -> Severity {
        let pre_cut = floor_char_boundary(raw_line, MAX_INGEST_FRAME_BYTES);
        let pre = raw_line.get(..pre_cut).unwrap_or_default().trim();
        let clean = scrub_text(pre);
        let inferred = Severity::infer_from_log_line(&clean);
        let severity = Severity::max_severity(explicit_severity, inferred);
        let sample = truncate_utf8_bounded(&clean, self.max_excerpt_bytes);

        self.total_ingested = self.total_ingested.saturating_add(1);
        if self.ring.len() >= self.max_ring_entries {
            self.ring.pop_front();
        }
        self.ring.push_back(sample.clone());

        if matches!(severity, Severity::Warn | Severity::Critical) {
            self.anomaly_events = self.anomaly_events.saturating_add(1);
            let clean_service = scrub_and_bound(service.trim(), MAX_FIELD_BYTES);
            let pattern = normalize_error_fingerprint(&clean, self.max_fingerprint_bytes);
            let fp = fingerprint_id(&clean_service, severity, &pattern);

            if let Some(existing) = self.clusters.get_mut(&fp) {
                existing.count = existing.count.saturating_add(1);
                if ts < existing.first_seen {
                    existing.first_seen = ts;
                }
                if ts >= existing.last_seen {
                    existing.last_seen = ts;
                    existing.sample = sample;
                }
            } else {
                if self.clusters.len() >= self.max_clusters {
                    self.evict_one_cluster();
                }
                self.clusters.insert(
                    fp.clone(),
                    AnomalyCluster {
                        fingerprint: fp,
                        service: clean_service,
                        severity,
                        pattern,
                        sample,
                        count: 1,
                        first_seen: ts,
                        last_seen: ts,
                    },
                );
            }
        }

        severity
    }

    pub fn ingest_bytes(&mut self, service: &str, raw_bytes: &[u8], ts: DateTime<Utc>) -> Severity {
        let bounded = raw_bytes
            .get(..raw_bytes.len().min(MAX_INGEST_FRAME_BYTES))
            .unwrap_or_default();
        let valid_len = utf8_floor_boundary(bounded);
        let valid_slice = bounded.get(..valid_len).unwrap_or_default();
        let text = String::from_utf8_lossy(valid_slice);
        self.ingest(service, &text, ts)
    }

    fn evict_one_cluster(&mut self) {
        let victim_key = self
            .clusters
            .iter()
            .min_by(|(ka, a), (kb, b)| {
                a.severity
                    .rank()
                    .cmp(&b.severity.rank())
                    .then_with(|| a.last_seen.cmp(&b.last_seen))
                    .then_with(|| a.count.cmp(&b.count))
                    .then_with(|| kb.cmp(ka))
            })
            .map(|(k, _)| k.clone());
        if let Some(key) = victim_key {
            self.clusters.remove(&key);
            self.dropped_clusters = self.dropped_clusters.saturating_add(1);
        }
    }

    pub fn recent_excerpts(&self) -> Vec<String> {
        self.ring.iter().cloned().collect()
    }

    pub fn sorted_clusters(&self) -> Vec<AnomalyCluster> {
        let mut out: Vec<AnomalyCluster> = self.clusters.values().cloned().collect();
        out.sort_by(|a, b| {
            b.severity
                .rank()
                .cmp(&a.severity.rank())
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| a.fingerprint.cmp(&b.fingerprint))
        });
        out
    }

    pub fn total_ingested(&self) -> u64 {
        self.total_ingested
    }

    pub fn anomaly_events(&self) -> u64 {
        self.anomaly_events
    }

    pub fn dropped_clusters(&self) -> u64 {
        self.dropped_clusters
    }

    pub fn summary(&self) -> AnomalyRollupSummary {
        let clusters = self.sorted_clusters();
        AnomalyRollupSummary {
            total_ingested: self.total_ingested,
            anomaly_events: self.anomaly_events,
            dropped_clusters: self.dropped_clusters,
            active_clusters: clusters.len(),
            ring_len: self.ring.len(),
            ring_capacity: self.max_ring_entries,
            clusters,
        }
    }

    pub fn approx_memory_bytes(&self) -> usize {
        let ring_bytes: usize = self.ring.iter().map(|s| s.len() + 24).sum();
        let cluster_bytes: usize = self
            .clusters
            .values()
            .map(|c| c.fingerprint.len() + c.service.len() + c.pattern.len() + c.sample.len() + 128)
            .sum();
        ring_bytes.saturating_add(cluster_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn bounded_rollup_caps_memory_under_ten_thousand_unique_error_flood() {
        let mut rollup = BoundedAnomalyRollup::new(16, 12, 256);
        let base_ts = Utc::now();
        let max_expected_bytes = 16
            * (16 + MAX_FIELD_BYTES + DEFAULT_MAX_FINGERPRINT_BYTES + 256 + 128)
            + 12 * (256 + 24);

        for i in 0u64..10_000 {
            let line = format!(
                "ERROR unique-storm-kind-{i:05} subsystem-alpha-{i} payload={}",
                "x".repeat(400)
            );
            let sev = rollup.ingest(
                "edge-svc",
                &line,
                base_ts + Duration::milliseconds(i as i64),
            );
            assert_eq!(sev, Severity::Critical);
            assert!(rollup.approx_memory_bytes() <= max_expected_bytes);
        }

        let summary = rollup.summary();
        assert_eq!(summary.total_ingested, 10_000);
        assert_eq!(summary.anomaly_events, 10_000);
        assert_eq!(summary.active_clusters, 16);
        assert_eq!(summary.ring_len, 12);
        assert_eq!(summary.dropped_clusters, 10_000 - 16);
        for cluster in &summary.clusters {
            assert!(cluster.sample.len() <= 256);
            assert!(cluster.pattern.len() <= DEFAULT_MAX_FINGERPRINT_BYTES);
            assert!(cluster.sample.ends_with(TRUNCATED_SUFFIX));
        }
    }

    #[test]
    fn bounded_rollup_clusters_error_storm_variants_and_redacts_secrets() {
        let mut rollup = BoundedAnomalyRollup::new(16, 8, 256);
        let base_ts = Utc::now();
        let sk_canary = ["sk", "-", "stormcanarysecret9876543210"].concat();
        let gh_canary = ["ghp_", "0123456789abcdef0123456789abcdef"].concat();
        let email_canary = ["ops", "example.com"].join("@");

        for i in 0u64..1_000 {
            let ts = base_ts + Duration::milliseconds(i as i64);
            let err_a = format!(
                "ERROR 2026-12-09T12:00:00Z req=550e8400-e29b-41d4-a716-44665544{:04x} upstream 198.51.100.{}:8080 timeout {}ms key={sk_canary}",
                i % 9999,
                (i % 250) + 1,
                100 + (i % 500)
            );
            let err_b = format!(
                "WARN tls handshake retry={} peer=192.0.2.{} trace=0x{:08x} user={email_canary}",
                i % 7,
                (i % 200) + 1,
                i + 0x1000
            );
            let err_c = format!(
                "FATAL storage quota exceeded bytes={} token={gh_canary}",
                4096 + i
            );
            rollup.ingest("gateway", &err_a, ts);
            rollup.ingest("gateway", &err_b, ts);
            rollup.ingest("storage", &err_c, ts);
        }

        let summary = rollup.summary();
        assert_eq!(summary.total_ingested, 3_000);
        assert_eq!(summary.anomaly_events, 3_000);
        assert_eq!(summary.active_clusters, 3);
        assert_eq!(summary.dropped_clusters, 0);
        assert_eq!(summary.clusters[0].severity, Severity::Critical);
        assert_eq!(summary.clusters[2].severity, Severity::Warn);
        for cluster in &summary.clusters {
            assert_eq!(cluster.count, 1_000);
            assert!(!cluster.pattern.contains(&sk_canary));
            assert!(!cluster.pattern.contains(&gh_canary));
            assert!(!cluster.pattern.contains(&email_canary));
            assert!(!cluster.sample.contains(&sk_canary));
            assert!(!cluster.sample.contains(&gh_canary));
            assert!(!cluster.sample.contains(&email_canary));
        }
        for excerpt in rollup.recent_excerpts() {
            assert!(!excerpt.contains(&sk_canary));
            assert!(!excerpt.contains(&gh_canary));
            assert!(!excerpt.contains(&email_canary));
        }
    }

    #[test]
    fn bounded_rollup_survives_adversarial_utf8_and_oversized_binary_frames() {
        let mut rollup = BoundedAnomalyRollup::new(8, 8, 128);
        let ts = Utc::now();
        let secret = ["sk", "-", "binaryframecanary1234567890"].concat();

        let mut oversized = format!("ERROR key={secret} ").into_bytes();
        oversized.extend_from_slice(&"汉🦀".repeat(25_000).into_bytes());
        oversized.extend_from_slice(&[0xff, 0xfe, 0x80, 0xc0, 0x00, 0xf0, 0x9f]);
        assert!(oversized.len() > MAX_INGEST_FRAME_BYTES);
        let sev = rollup.ingest_bytes("chaos-svc", &oversized, ts);
        assert_eq!(sev, Severity::Critical);

        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        for round in 0..256 {
            let len = ((seed >> 16) as usize % 512) + 1;
            let mut frame = Vec::with_capacity(len + 16);
            if round % 2 == 0 {
                frame.extend_from_slice(b"ERROR ");
            } else {
                frame.extend_from_slice(b"WARN ");
            }
            for _ in 0..len {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                frame.push((seed >> 24) as u8);
            }
            let _ = rollup.ingest_bytes("fuzz-svc", &frame, ts);
        }

        let summary = rollup.summary();
        assert!(summary.active_clusters <= 8);
        assert!(summary.ring_len <= 8);
        for cluster in &summary.clusters {
            assert!(cluster.sample.len() <= 128);
            assert!(cluster.pattern.len() <= 128);
            assert!(!cluster.sample.contains(&secret));
            assert!(!cluster.pattern.contains(&secret));
            assert!(std::str::from_utf8(cluster.sample.as_bytes()).is_ok());
            assert!(std::str::from_utf8(cluster.pattern.as_bytes()).is_ok());
        }
    }

    #[test]
    fn bounded_rollup_evicts_lower_severity_before_critical_under_pressure() {
        let mut rollup = BoundedAnomalyRollup::new(2, 4, 128);
        let t0 = Utc::now();
        rollup.ingest("svc", "ERROR critical-alpha", t0);
        rollup.ingest("svc", "WARN warn-beta", t0 + Duration::seconds(1));
        rollup.ingest("svc", "ERROR critical-gamma", t0 + Duration::seconds(2));

        let summary = rollup.summary();
        assert_eq!(summary.active_clusters, 2);
        assert_eq!(summary.dropped_clusters, 1);
        assert!(
            summary
                .clusters
                .iter()
                .all(|c| c.severity == Severity::Critical)
        );
    }
}
