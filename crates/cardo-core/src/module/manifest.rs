use super::{Capability, ModuleManifest, SlotKind};
use crate::crypto::{sign_ed25519_hex, verify_ed25519_hex};
use anyhow::{Context, Result, bail};
use ed25519_dalek::SigningKey;
use serde::Serialize;

pub fn canonical_manifest_bytes(manifest: &ModuleManifest) -> Vec<u8> {
    #[derive(Serialize)]
    struct CanonicalManifest<'a> {
        id: &'a str,
        version: &'a str,
        slot: SlotKind,
        sha256: &'a str,
        capabilities: Vec<Capability>,
        description: &'a str,
        builtin: bool,
    }

    let mut capabilities = manifest.capabilities.clone();
    capabilities.sort();
    capabilities.dedup();

    let canonical = CanonicalManifest {
        id: &manifest.id,
        version: &manifest.version,
        slot: manifest.slot,
        sha256: &manifest.sha256,
        capabilities,
        description: &manifest.description,
        builtin: manifest.builtin,
    };

    let mut out = b"cardo-manifest-v1:".to_vec();
    if let Ok(json) = serde_json::to_vec(&canonical) {
        out.extend_from_slice(&json);
    }
    out
}

pub fn sign_manifest_hex(signing_key: &SigningKey, manifest: &ModuleManifest) -> String {
    let payload = canonical_manifest_bytes(manifest);
    sign_ed25519_hex(signing_key, &payload)
}

pub fn verify_manifest_signature(pubkey_hex: &str, manifest: &ModuleManifest) -> Result<()> {
    if manifest.id.trim().is_empty() {
        bail!("module manifest id must not be empty");
    }
    if manifest.version.trim().is_empty() {
        bail!("module manifest version must not be empty");
    }
    if manifest.sha256.len() != 64 || !manifest.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("module manifest sha256 must be 64 hex characters");
    }
    let payload = canonical_manifest_bytes(manifest);
    verify_ed25519_hex(pubkey_hex, &payload, &manifest.ed25519_sig).with_context(|| {
        format!(
            "invalid Ed25519 signature on module manifest '{}'",
            manifest.id
        )
    })
}
