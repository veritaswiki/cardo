//! Constant-time comparisons, SHA-256 helpers, HMAC-SHA256 anti-replay probe
//! signing/verification, and strict `0700`/`0600` file permission utilities.

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Default allowed timestamp skew window (in seconds) for probe HMAC payloads.
pub const DEFAULT_PROBE_REPLAY_WINDOW_SECS: u64 = 300;
const IO_BUF_BYTES: usize = 64 * 1024;

/// Constant-time equality over byte slices.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Constant-time equality over UTF-8 strings using SHA-256 digests so token
/// length differences cannot leak timing side-channels.
pub fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    bool::from(ha.ct_eq(&hb)) && a.len() == b.len()
}

/// Computes lowercase hex SHA-256 over an in-memory slice.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// Encodes bytes as unpadded URL-safe Base64 (RFC 4648 §5, used for JWT & PKCE S256).
pub fn base64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decodes unpadded URL-safe Base64.
pub fn base64url_decode(raw: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(raw.trim())
        .context("invalid base64url payload")
}

/// Computes an OAuth 2.1 PKCE `S256` code challenge (`BASE64URL(SHA256(verifier))`).
pub fn pkce_s256_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    base64url_encode(&digest)
}

/// Computes lowercase hex SHA-256 and byte size of a file using bounded buffers.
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
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

/// Signs a probe payload with HMAC-SHA256 over `"{timestamp}.{nonce}." || body`.
pub fn sign_probe_payload(
    secret: &[u8],
    timestamp: i64,
    nonce: &str,
    body: &[u8],
) -> Result<String> {
    if secret.is_empty() {
        bail!("probe HMAC secret must not be empty");
    }
    if nonce.trim().is_empty() || nonce.contains('.') || nonce.len() > 128 {
        bail!("probe nonce must be 1..=128 non-empty chars without '.'");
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

/// Verifies an HMAC-SHA256 probe payload signature and checks timestamp skew
/// within `max_skew_secs` (pass `DEFAULT_PROBE_REPLAY_WINDOW_SECS` for 300s).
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

/// Thread-safe anti-replay cache tracking seen `(timestamp, nonce)` tokens within
/// a sliding replay window.
#[derive(Debug)]
pub struct ReplayGuard {
    window_secs: u64,
    seen: Mutex<HashMap<String, i64>>,
}

impl ReplayGuard {
    pub fn new(window_secs: u64) -> Self {
        Self {
            window_secs: window_secs.max(1),
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Verifies both HMAC signature freshness and single-use nonce uniqueness.
    pub fn verify_and_record(
        &self,
        secret: &[u8],
        timestamp: i64,
        nonce: &str,
        body: &[u8],
        signature_hex: &str,
        now_ts: i64,
    ) -> Result<()> {
        verify_probe_payload(
            secret,
            timestamp,
            nonce,
            body,
            signature_hex,
            now_ts,
            self.window_secs,
        )?;

        let key = format!("{timestamp}:{nonce}");
        let mut guard = self
            .seen
            .lock()
            .map_err(|_| anyhow::anyhow!("replay guard mutex poisoned"))?;
        let window = self.window_secs;
        guard.retain(|_, ts| now_ts.abs_diff(*ts) <= window);
        if guard.contains_key(&key) {
            bail!("replayed probe payload detected for nonce '{nonce}'");
        }
        guard.insert(key, timestamp);
        Ok(())
    }
}

/// Creates directory (including parents) and sets mode `0700` on Unix.
pub fn ensure_dir_0700(path: &Path) -> Result<()> {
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

/// Atomically writes `data` to `path` with strict `0600` permissions on Unix.
pub fn write_file_0600(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("file path '{}' has no parent directory", path.display()))?;
    if !parent.exists() {
        ensure_dir_0700(parent)?;
    }

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid file name in '{}'", path.display()))?;
    let tmp_path = parent.join(format!(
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
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .with_context(|| format!("failed creating temp file {}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("failed enforcing 0600 on {}", tmp_path.display()))?;
        }
        file.write_all(data)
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

/// Verifies on Unix that `path` has no group or world permission bits (`mode & 0o077 == 0`).
pub fn verify_mode_0600(path: &Path) -> Result<()> {
    let meta =
        std::fs::metadata(path).with_context(|| format!("failed stat on {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "file '{}' has overly permissive mode {:04o}; expected 0600 (no group/other access)",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_equality_and_pkce_s256_work() {
        assert!(constant_time_eq(b"secret-1", b"secret-1"));
        assert!(!constant_time_eq(b"secret-1", b"secret-2"));
        assert!(!constant_time_eq(b"short", b"longer"));
        assert!(constant_time_str_eq("token-abc", "token-abc"));
        assert!(!constant_time_str_eq("token-abc", "token-abd"));

        // RFC 7636 Appendix B test vector
        assert_eq!(
            pkce_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let decoded = base64url_decode(&base64url_encode(b"cardo-hub")).unwrap();
        assert_eq!(decoded, b"cardo-hub");
    }

    #[test]
    fn dir_0700_and_file_0600_helpers_enforce_modes() {
        let dir = tempfile::tempdir().unwrap();
        let secure_dir = dir.path().join("vault");
        ensure_dir_0700(&secure_dir).unwrap();
        let secret_file = secure_dir.join("cred.token");
        write_file_0600(&secret_file, b"placeholder").unwrap();
        verify_mode_0600(&secret_file).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dmode = std::fs::metadata(&secure_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dmode, 0o700);
            std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(verify_mode_0600(&secret_file).is_err());
        }
    }
}
