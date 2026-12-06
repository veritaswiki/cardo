//! Constant-time comparisons, SHA-256 & Ed25519 helpers, HMAC-SHA256 anti-replay
//! probe signing/verification, and strict `0700`/`0600` atomic file IO utilities.

use anyhow::{Context, Result, bail};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Default allowed timestamp skew window (in seconds) for probe HMAC payloads.
pub const DEFAULT_PROBE_REPLAY_WINDOW_SECS: u64 = 300;
/// Upper bound on in-memory entries retained by `ReplayGuard`.
pub const MAX_REPLAY_ENTRIES: usize = 16_384;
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

/// Generates `num_bytes` cryptographically secure random bytes encoded as unpadded base64url.
pub fn random_base64url(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    base64url_encode(&buf)
}

/// Generates a prefixed high-entropy opaque token (`<prefix>_<43-char base64url>`,
/// 256 bits of OS entropy), such as `cardo_pat_<43-char>` or `cardo_sid_<43-char>`.
///
/// Accepts either `"cardo_pat"` or `"cardo_pat_"` without duplicating the separator.
pub fn generate_prefixed_token(prefix: &str) -> String {
    let clean = prefix.trim();
    let secret = random_base64url(32);
    if clean.is_empty() {
        secret
    } else if clean.ends_with('_') || clean.ends_with('-') {
        format!("{clean}{secret}")
    } else {
        format!("{clean}_{secret}")
    }
}

/// Computes lowercase hex SHA-256 over an opaque token string for constant-time DB lookup
/// without persisting plaintext session or API token secrets.
pub fn hash_token_sha256_hex(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

const ARGON2ID_MEMORY_KIB: u32 = 19_456;
const ARGON2ID_ITERATIONS: u32 = 2;
const ARGON2ID_PARALLELISM: u32 = 1;
const MAX_PASSWORD_BYTES: usize = 1024;

/// Hashes a user password with Argon2id (OWASP baseline: `m=19456 KiB`, `t=2`, `p=1`,
/// fresh 128-bit CSPRNG salt) and returns a standard PHC string (`$argon2id$v=19$...`).
pub fn hash_password_argon2id(password: &str) -> Result<String> {
    if password.is_empty() {
        bail!("password must not be empty");
    }
    if password.len() > MAX_PASSWORD_BYTES {
        bail!("password exceeds maximum allowed length of {MAX_PASSWORD_BYTES} bytes");
    }
    let params = Params::new(
        ARGON2ID_MEMORY_KIB,
        ARGON2ID_ITERATIONS,
        ARGON2ID_PARALLELISM,
        None,
    )
    .map_err(|e| anyhow::anyhow!("invalid argon2id parameters: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut salt_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| anyhow::anyhow!("failed encoding argon2 salt: {e}"))?;
    let phc = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("failed hashing password with argon2id: {e}"))?;
    Ok(phc.to_string())
}

/// Verifies a plaintext password against an Argon2id PHC hash string in constant time.
/// Rejects malformed hashes and non-Argon2id algorithms fail-closed.
pub fn verify_password_argon2id(password: &str, phc_hash: &str) -> bool {
    if password.is_empty() || password.len() > MAX_PASSWORD_BYTES || phc_hash.trim().is_empty() {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(phc_hash.trim()) else {
        return false;
    };
    if parsed.algorithm.as_str() != Algorithm::Argon2id.as_str() {
        return false;
    }
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Computes HMAC-SHA256 over `data` using `key` and encodes the digest as unpadded base64url.
pub fn hmac_sha256_b64url(key: &[u8], data: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any byte length"); // INVARIANT: HMAC accepts any key length
    mac.update(data);
    base64url_encode(&mac.finalize().into_bytes())
}

// ---------------------------------------------------------------------------
// Ed25519 Signing & Verification Helpers
// ---------------------------------------------------------------------------

/// Generates a fresh Ed25519 signing key and its lowercase hex-encoded 32-byte public key.
pub fn generate_ed25519_keypair() -> (SigningKey, String) {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    (signing_key, pubkey_hex)
}

/// Validates and decodes a 32-byte lowercase/uppercase hex Ed25519 public key.
pub fn verify_ed25519_pubkey_hex(pubkey_hex: &str) -> Result<VerifyingKey> {
    let raw = hex::decode(pubkey_hex.trim())
        .with_context(|| "invalid hex encoding in Ed25519 public key")?;
    let bytes: [u8; 32] = raw.try_into().map_err(|_| {
        anyhow::anyhow!("Ed25519 public key must be exactly 32 bytes (64 hex chars)")
    })?;
    VerifyingKey::from_bytes(&bytes).context("invalid Ed25519 public key point")
}

/// Signs arbitrary bytes with an Ed25519 `SigningKey` and returns the 64-byte hex signature.
pub fn sign_ed25519_hex(signing_key: &SigningKey, payload: &[u8]) -> String {
    let sig = signing_key.sign(payload);
    hex::encode(sig.to_bytes())
}

/// Verifies a hex-encoded 64-byte Ed25519 signature strictly (`verify_strict`) over `payload`.
pub fn verify_ed25519_hex(pubkey_hex: &str, payload: &[u8], sig_hex: &str) -> Result<()> {
    let vk = verify_ed25519_pubkey_hex(pubkey_hex)?;
    let sig_raw =
        hex::decode(sig_hex.trim()).with_context(|| "invalid hex encoding in Ed25519 signature")?;
    let sig_bytes: [u8; 64] = sig_raw.try_into().map_err(|_| {
        anyhow::anyhow!("Ed25519 signature must be exactly 64 bytes (128 hex chars)")
    })?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(payload, &sig)
        .context("Ed25519 signature verification failed")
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
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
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

/// Thread-safe, memory-bounded anti-replay cache tracking seen `(timestamp, nonce)`
/// tokens within a dynamically updatable sliding replay window.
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

    /// Dynamically updates the allowed replay timestamp window (e.g. on config hot-reload).
    pub fn set_window_secs(&self, window_secs: u64) {
        self.window_secs
            .store(window_secs.max(1), Ordering::Release);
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

/// Enforces `0600` permissions on an existing non-symlink file on Unix (no-op on non-Unix).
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

/// Atomically writes `bytes` to `path` via a sibling temp file, fsyncing and
/// enforcing Unix file `mode` (e.g. `0o600` or `0o755`) before rename.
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

/// Atomically writes `data` to `path` with strict `0600` permissions on Unix.
pub fn write_file_0600(path: &Path, data: &[u8]) -> Result<()> {
    atomic_write_file_mode(path, data, 0o600)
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

/// Computes raw SHA-256 digest bytes (used for PKCE S256 challenges).
pub fn sha256_digest(input: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(input);
    hasher.finalize().into()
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
            set_file_0600(&secret_file).unwrap();
            verify_mode_0600(&secret_file).unwrap();

            let exec_file = secure_dir.join("bin.out");
            atomic_write_file_mode(&exec_file, b"exec", 0o755).unwrap();
            let emode = std::fs::metadata(&exec_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(emode, 0o755);

            // Symlink refusal: set_file_0600 must reject symlinks and not chmod the target
            let link_target = secure_dir.join("target.txt");
            std::fs::write(&link_target, b"target").unwrap();
            std::fs::set_permissions(&link_target, std::fs::Permissions::from_mode(0o644)).unwrap();
            let link_path = secure_dir.join("cred.link");
            std::os::unix::fs::symlink(&link_target, &link_path).unwrap();
            assert!(set_file_0600(&link_path).is_err());
            let tmode = std::fs::metadata(&link_target)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(tmode, 0o644);
        }
    }

    #[test]
    fn ed25519_random_hmac_and_bounded_replay_guard_work() {
        let (sk, pk_hex) = generate_ed25519_keypair();
        let sig = sign_ed25519_hex(&sk, b"cardo-crypto-payload");
        verify_ed25519_hex(&pk_hex, b"cardo-crypto-payload", &sig).unwrap();
        assert!(verify_ed25519_hex(&pk_hex, b"tampered", &sig).is_err());

        let r1 = random_base64url(24);
        let r2 = random_base64url(24);
        assert_eq!(base64url_decode(&r1).unwrap().len(), 24);
        assert_ne!(r1, r2);

        let mac1 = hmac_sha256_b64url(b"k1", b"msg");
        let mac2 = hmac_sha256_b64url(b"k1", b"msg");
        let mac3 = hmac_sha256_b64url(b"k2", b"msg");
        assert_eq!(mac1, mac2);
        assert_ne!(mac1, mac3);

        // ReplayGuard: dynamic window update + bounded memory cap evicting oldest timestamp
        let guard = ReplayGuard::with_max_entries(300, 3);
        let secret = b"probe-secret";
        let body = b"{}";
        let now = 1_760_000_000i64;
        for i in 0..5i64 {
            let ts = now + i;
            let nonce = format!("n-{i}");
            let s = sign_probe_payload(secret, ts, &nonce, body).unwrap();
            guard
                .verify_and_record(secret, ts, &nonce, body, &s, now + 4)
                .unwrap();
        }
        assert_eq!(guard.seen.lock().unwrap().len(), 3);
        // Most recent entries remain protected against replay
        let recent_sig = sign_probe_payload(secret, now + 4, "n-4", body).unwrap();
        assert!(
            guard
                .verify_and_record(secret, now + 4, "n-4", body, &recent_sig, now + 4)
                .is_err()
        );

        // Dynamic window shrinkage rejects previously acceptable skew
        guard.set_window_secs(10);
        assert_eq!(guard.window_secs(), 10);
        let old_sig = sign_probe_payload(secret, now - 30, "n-skew", body).unwrap();
        assert!(
            guard
                .verify_and_record(secret, now - 30, "n-skew", body, &old_sig, now)
                .is_err()
        );
    }

    #[test]
    fn argon2id_password_hashing_and_prefixed_tokens_work() {
        let phc1 = hash_password_argon2id("correct horse battery staple").unwrap();
        let phc2 = hash_password_argon2id("correct horse battery staple").unwrap();
        assert!(phc1.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert_ne!(phc1, phc2, "fresh CSPRNG salt must differ across hashes");
        assert!(verify_password_argon2id(
            "correct horse battery staple",
            &phc1
        ));
        assert!(verify_password_argon2id(
            "correct horse battery staple",
            &phc2
        ));
        assert!(!verify_password_argon2id("wrong password", &phc1));
        assert!(!verify_password_argon2id("", &phc1));
        assert!(!verify_password_argon2id(
            "correct horse battery staple",
            "not-a-phc-hash"
        ));
        assert!(hash_password_argon2id("").is_err());
        assert!(hash_password_argon2id(&"a".repeat(MAX_PASSWORD_BYTES + 1)).is_err());

        // Reject algorithm downgrade from argon2id to argon2i
        let downgraded = phc1.replacen("$argon2id$", "$argon2i$", 1);
        assert!(!verify_password_argon2id(
            "correct horse battery staple",
            &downgraded
        ));

        // Prefixed tokens (`cardo_pat_` / `cardo_sid_`) + SHA-256 hex digest
        let pat_a = generate_prefixed_token("cardo_pat");
        let pat_b = generate_prefixed_token("cardo_pat_");
        let sid_a = generate_prefixed_token("cardo_sid");
        let sid_b = generate_prefixed_token("cardo_sid_");
        assert!(pat_a.starts_with("cardo_pat_"));
        assert!(pat_b.starts_with("cardo_pat_"));
        assert!(!pat_b.starts_with("cardo_pat__"));
        assert_eq!(pat_a.len(), "cardo_pat_".len() + 43);
        assert_eq!(pat_b.len(), "cardo_pat_".len() + 43);
        assert!(sid_a.starts_with("cardo_sid_"));
        assert!(sid_b.starts_with("cardo_sid_"));
        assert_eq!(sid_a.len(), "cardo_sid_".len() + 43);
        assert_eq!(sid_b.len(), "cardo_sid_".len() + 43);
        assert_ne!(pat_a, pat_b);
        assert_ne!(sid_a, sid_b);

        let digest = hash_token_sha256_hex(&pat_a);
        assert_eq!(digest.len(), 64);
        assert_eq!(digest, sha256_hex(pat_a.as_bytes()));
    }
}
