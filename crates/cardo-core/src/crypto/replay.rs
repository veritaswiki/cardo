use super::primitives::constant_time_eq;
use anyhow::{Context, Result, bail};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_PROBE_REPLAY_WINDOW_SECS: u64 = 300;
pub const MAX_REPLAY_ENTRIES: usize = 16_384;
pub const MAX_REPLAY_NONCE_BYTES: usize = 128;

pub fn sign_probe_payload(
    secret: &[u8],
    timestamp: i64,
    nonce: &str,
    body: &[u8],
) -> Result<String> {
    if secret.is_empty() {
        bail!("probe HMAC secret must not be empty");
    }
    if nonce.trim().is_empty()
        || nonce.contains('.')
        || nonce.len() > MAX_REPLAY_NONCE_BYTES
        || nonce.chars().any(char::is_control)
    {
        bail!(
            "probe nonce must be 1..={MAX_REPLAY_NONCE_BYTES} non-empty chars without '.' or control characters"
        );
    }
    let mut mac =
        HmacSha256::new_from_slice(secret).context("failed initializing HMAC-SHA256 key")?;
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(nonce.as_bytes());
    mac.update(b".");
    mac.update(body);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub fn verify_probe_payload(
    secret: &[u8],
    timestamp: i64,
    nonce: &str,
    body: &[u8],
    signature_hex: &str,
    now_ts: i64,
    max_skew_secs: u64,
) -> Result<()> {
    if secret.is_empty() {
        bail!("probe HMAC secret must not be empty");
    }
    let skew = now_ts.abs_diff(timestamp);
    if skew > max_skew_secs {
        bail!("probe signature timestamp outside allowed {max_skew_secs}s window (skew={skew}s)");
    }
    let expected_hex = sign_probe_payload(secret, timestamp, nonce, body)?;
    let provided =
        hex::decode(signature_hex.trim()).with_context(|| "invalid hex in probe HMAC signature")?;
    let expected = hex::decode(&expected_hex).context("internal hex decode error")?;
    if !constant_time_eq(&provided, &expected) {
        bail!("probe HMAC-SHA256 signature mismatch");
    }
    Ok(())
}

#[derive(Debug)]
pub struct ReplayGuard {
    window_secs: AtomicU64,
    max_entries: usize,
    seen: Mutex<HashMap<String, i64>>,
}

impl ReplayGuard {
    pub fn new(window_secs: u64) -> Self {
        Self::with_max_entries(window_secs, MAX_REPLAY_ENTRIES)
    }

    pub fn with_max_entries(window_secs: u64, max_entries: usize) -> Self {
        Self {
            window_secs: AtomicU64::new(window_secs.max(1)),
            max_entries: max_entries.max(1),
            seen: Mutex::new(HashMap::new()),
        }
    }

    pub fn window_secs(&self) -> u64 {
        self.window_secs.load(Ordering::Acquire)
    }

    pub fn set_window_secs(&self, window_secs: u64) {
        self.window_secs
            .store(window_secs.max(1), Ordering::Release);
    }

    pub fn verify_and_record(
        &self,
        secret: &[u8],
        timestamp: i64,
        nonce: &str,
        body: &[u8],
        signature_hex: &str,
        now_ts: i64,
    ) -> Result<()> {
        if nonce.trim().is_empty()
            || nonce.len() > MAX_REPLAY_NONCE_BYTES
            || nonce.chars().any(char::is_control)
        {
            bail!(
                "probe nonce must be 1..={MAX_REPLAY_NONCE_BYTES} non-empty bytes without control characters"
            );
        }
        let window = self.window_secs();
        verify_probe_payload(
            secret,
            timestamp,
            nonce,
            body,
            signature_hex,
            now_ts,
            window,
        )?;

        let key = format!("{timestamp}:{nonce}");
        let mut guard = self
            .seen
            .lock()
            .map_err(|_| anyhow::anyhow!("replay guard mutex poisoned"))?;
        guard.retain(|_, ts| now_ts.abs_diff(*ts) <= window);
        if guard.contains_key(&key) {
            bail!("replayed probe payload detected for nonce '{nonce}'");
        }
        while guard.len() >= self.max_entries {
            let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            guard.remove(&oldest_key);
        }
        guard.insert(key, timestamp);
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn seen_len(&self) -> usize {
        self.seen.lock().map(|g| g.len()).unwrap_or(0)
    }
}
