use anyhow::{Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use std::sync::atomic::{Ordering, compiler_fence};

pub fn generate_ed25519_keypair() -> (SigningKey, String) {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    std::hint::black_box(&seed);
    compiler_fence(Ordering::SeqCst);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    (signing_key, pubkey_hex)
}

pub fn verify_ed25519_pubkey_hex(pubkey_hex: &str) -> Result<VerifyingKey> {
    let raw = hex::decode(pubkey_hex.trim())
        .with_context(|| "invalid hex encoding in Ed25519 public key")?;
    let bytes: [u8; 32] = raw.try_into().map_err(|_| {
        anyhow::anyhow!("Ed25519 public key must be exactly 32 bytes (64 hex chars)")
    })?;
    VerifyingKey::from_bytes(&bytes).context("invalid Ed25519 public key point")
}

pub fn sign_ed25519_hex(signing_key: &SigningKey, payload: &[u8]) -> String {
    let sig = signing_key.sign(payload);
    hex::encode(sig.to_bytes())
}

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
