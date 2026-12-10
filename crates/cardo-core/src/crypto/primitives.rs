use anyhow::{Context, Result, bail};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const ARGON2ID_MEMORY_KIB: u32 = 19_456;
const ARGON2ID_MAX_MEMORY_KIB: u32 = 262_144;
const ARGON2ID_ITERATIONS: u32 = 2;
const ARGON2ID_MAX_ITERATIONS: u32 = 16;
const ARGON2ID_PARALLELISM: u32 = 1;
const ARGON2ID_MAX_PARALLELISM: u32 = 4;
const MAX_PASSWORD_BYTES: usize = 1024;

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

pub fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    bool::from(ha.ct_eq(&hb)) && a.len() == b.len()
}

pub fn sha256_digest(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hasher.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_digest(data))
}

pub fn base64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn base64url_decode(raw: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(raw.trim())
        .context("invalid base64url payload")
}

pub fn pkce_s256_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    base64url_encode(&digest)
}

pub fn random_base64url(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    base64url_encode(&buf)
}

pub fn generate_prefixed_token(prefix: &str) -> String {
    let clean = prefix.trim();
    let entropy = random_base64url(32);
    if clean.is_empty() {
        entropy
    } else if clean.ends_with('_') || clean.ends_with('-') {
        format!("{clean}{entropy}")
    } else {
        format!("{clean}_{entropy}")
    }
}

pub fn hash_token_sha256_hex(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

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
    if parsed.version != Some(u32::from(Version::V0x13)) {
        return false;
    }
    let m_cost = parsed
        .params
        .get("m")
        .and_then(|v| v.decimal().ok())
        .unwrap_or(0);
    let t_cost = parsed
        .params
        .get("t")
        .and_then(|v| v.decimal().ok())
        .unwrap_or(0);
    let p_cost = parsed
        .params
        .get("p")
        .and_then(|v| v.decimal().ok())
        .unwrap_or(0);
    if !(ARGON2ID_MEMORY_KIB..=ARGON2ID_MAX_MEMORY_KIB).contains(&m_cost)
        || !(ARGON2ID_ITERATIONS..=ARGON2ID_MAX_ITERATIONS).contains(&t_cost)
        || !(ARGON2ID_PARALLELISM..=ARGON2ID_MAX_PARALLELISM).contains(&p_cost)
    {
        return false;
    }
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn hmac_sha256_b64url(key: &[u8], data: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any byte length"); // INVARIANT: HMAC accepts any key length
    mac.update(data);
    base64url_encode(&mac.finalize().into_bytes())
}
