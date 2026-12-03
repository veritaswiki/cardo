//! Market security sandbox & default Deny-All capability enforcement for Bagua
//! capability slots.
//!
//! Every third-party / hot-swapped module MUST pass:
//! 1. Slot identity check (`manifest.slot == expected_slot`);
//! 2. Strict Ed25519 signature verification over canonical manifest bytes;
//! 3. Least-privilege capability boundary check for its target slot;
//! 4. Runtime default Deny-All `CapabilityGuard` checks on privileged actions.

use anyhow::{Result, bail};
use cardo_core::module::{
    Capability, CapabilityGuard, ModuleManifest, SandboxGuard, SandboxViolation, SlotKind,
    verify_manifest_signature,
};

/// Least-privilege capability ceiling permitted for each Bagua slot.
///
/// Even a signed manifest cannot request capabilities outside its slot's
/// orthogonal domain (e.g. a `Portal` module can never claim `ApplyConfig` or
/// `ReadSecretsRef`).
pub const fn allowed_capabilities_for_slot(slot: SlotKind) -> &'static [Capability] {
    match slot {
        SlotKind::Identity => &[
            Capability::ReadConfig,
            Capability::ReadSecretsRef,
            Capability::NetworkProbe,
        ],
        SlotKind::VaultRef => &[Capability::ReadConfig, Capability::ReadSecretsRef],
        SlotKind::Ingress => &[Capability::ReadConfig, Capability::NetworkProbe],
        SlotKind::Mesh => &[
            Capability::ReadConfig,
            Capability::ReadTelemetry,
            Capability::ReadTailscale,
            Capability::NetworkProbe,
        ],
        SlotKind::AiPipe => &[
            Capability::ReadConfig,
            Capability::ReadSecretsRef,
            Capability::InspectTraffic,
            Capability::ModifyHeaders,
            Capability::EnforceToolPolicy,
            Capability::RouteModels,
        ],
        SlotKind::Portal => &[Capability::ReadConfig, Capability::NetworkProbe],
        SlotKind::Ledger => &[
            Capability::ReadConfig,
            Capability::ReadLogs,
            Capability::WriteLogs,
            Capability::ReadTelemetry,
        ],
        SlotKind::ControlMcp => &[
            Capability::ReadConfig,
            Capability::ProposeConfig,
            Capability::ApplyConfig,
            Capability::ReadLogs,
            Capability::ManageUpdate,
        ],
    }
}

/// Validates that every requested capability is permitted within `slot`'s
/// orthogonal least-privilege boundary.
pub fn validate_slot_capabilities(slot: SlotKind, capabilities: &[Capability]) -> Result<()> {
    let ceiling = allowed_capabilities_for_slot(slot);
    for cap in capabilities {
        if !ceiling.contains(cap) {
            bail!(
                "capability '{cap:?}' is outside the least-privilege boundary for slot '{slot:?}'"
            );
        }
    }
    Ok(())
}

/// Strictly verifies a signed module manifest for `expected_slot`:
/// - rejects slot mismatch,
/// - rejects empty/unsigned or 1-bit tampered Ed25519 signatures,
/// - rejects capabilities outside the slot's least-privilege ceiling,
/// - returns a concrete default Deny-All `CapabilityGuard`.
pub fn verify_signed_manifest(
    pubkey_hex: &str,
    manifest: &ModuleManifest,
    expected_slot: SlotKind,
) -> Result<CapabilityGuard> {
    if manifest.slot != expected_slot {
        bail!(
            "manifest slot mismatch: expected {:?}, got {:?}",
            expected_slot,
            manifest.slot
        );
    }
    if manifest.ed25519_sig.trim().is_empty() {
        bail!(
            "module manifest '{}' is unsigned (missing ed25519_sig)",
            manifest.id
        );
    }
    verify_manifest_signature(pubkey_hex, manifest)?;
    validate_slot_capabilities(expected_slot, &manifest.capabilities)?;
    Ok(CapabilityGuard::from_manifest(manifest))
}

/// Enforces a single required capability against a `SandboxGuard`.
pub fn enforce_capability(
    guard: &dyn SandboxGuard,
    required: Capability,
) -> std::result::Result<(), SandboxViolation> {
    guard.check_capability(required)
}

/// Enforces all required capabilities against a `SandboxGuard`, failing on the
/// first missing grant.
pub fn enforce_all_capabilities(
    guard: &dyn SandboxGuard,
    required: &[Capability],
) -> std::result::Result<(), SandboxViolation> {
    for cap in required {
        guard.check_capability(*cap)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardo_core::crypto::sha256_hex;
    use cardo_core::module::{generate_ed25519_keypair, sign_manifest_hex};

    fn sample_manifest(slot: SlotKind, caps: Vec<Capability>) -> ModuleManifest {
        ModuleManifest {
            id: "market.example.mod".to_string(),
            version: "0.2.0".to_string(),
            slot,
            sha256: sha256_hex(b"sample-module-payload"),
            ed25519_sig: String::new(),
            capabilities: caps,
            description: "Sample signed market module".to_string(),
            builtin: false,
        }
    }

    #[test]
    fn signed_manifest_passes_and_enforces_default_deny_all() {
        let (sk, pk_hex) = generate_ed25519_keypair();
        let mut manifest = sample_manifest(
            SlotKind::AiPipe,
            vec![Capability::InspectTraffic, Capability::EnforceToolPolicy],
        );
        manifest.ed25519_sig = sign_manifest_hex(&sk, &manifest);

        let guard = verify_signed_manifest(&pk_hex, &manifest, SlotKind::AiPipe).unwrap();
        assert!(enforce_capability(&guard, Capability::InspectTraffic).is_ok());
        assert!(
            enforce_all_capabilities(
                &guard,
                &[Capability::InspectTraffic, Capability::EnforceToolPolicy]
            )
            .is_ok()
        );
        // Unrequested capability is denied by default
        let violation = enforce_capability(&guard, Capability::RouteModels).unwrap_err();
        assert_eq!(violation.required, Capability::RouteModels);
        assert_eq!(violation.slot, SlotKind::AiPipe);
    }

    #[test]
    fn unsigned_tampered_and_escalated_manifests_are_rejected() {
        let (sk, pk_hex) = generate_ed25519_keypair();

        // 1. Unsigned rejected
        let unsigned = sample_manifest(SlotKind::Portal, vec![Capability::ReadConfig]);
        assert!(verify_signed_manifest(&pk_hex, &unsigned, SlotKind::Portal).is_err());

        // 2. 1-bit tampered signature rejected
        let mut signed = unsigned.clone();
        signed.ed25519_sig = sign_manifest_hex(&sk, &signed);
        let mut tampered_sig = signed.clone();
        let mut bytes = hex::decode(&tampered_sig.ed25519_sig).unwrap();
        bytes[0] ^= 0x01;
        tampered_sig.ed25519_sig = hex::encode(bytes);
        assert!(verify_signed_manifest(&pk_hex, &tampered_sig, SlotKind::Portal).is_err());

        // 3. 1-bit tampered payload field rejected
        let mut tampered_desc = signed.clone();
        tampered_desc.description.push('!');
        assert!(verify_signed_manifest(&pk_hex, &tampered_desc, SlotKind::Portal).is_err());

        // 4. Slot mismatch rejected
        assert!(verify_signed_manifest(&pk_hex, &signed, SlotKind::Ingress).is_err());

        // 5. Out-of-slot privilege escalation rejected even when legitimately signed
        let mut escalated = sample_manifest(
            SlotKind::Portal,
            vec![Capability::ReadConfig, Capability::ApplyConfig],
        );
        escalated.ed25519_sig = sign_manifest_hex(&sk, &escalated);
        let err = verify_signed_manifest(&pk_hex, &escalated, SlotKind::Portal).unwrap_err();
        assert!(err.to_string().contains("least-privilege"));
    }
}
