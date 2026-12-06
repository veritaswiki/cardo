//! Bagua 8 orthogonal capability slots, Ed25519 manifest signing/verification,
//! default Deny-All capability sandbox guard, and frozen slot traits.

mod slots;
pub use slots::*;

use crate::crypto::{sign_ed25519_hex, verify_ed25519_hex};
use anyhow::{Context, Result, bail};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

// ---------------------------------------------------------------------------
// Bagua 8 Orthogonal Slots & Capabilities (Default Deny-All)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotKind {
    /// 乾 — Identity federation (Amp JWT, OAuth 2.1, Static Bearer, Admin Session).
    Identity,
    /// 坤 — Secret references (`env:` / `file:` 0600) & redaction adapter.
    VaultRef,
    /// 震 — Public edge ingress (Cloudflare Tunnel / Access / dual-track routes).
    Ingress,
    /// 巽 — Private mesh (Tailscale exposures, local host metrics, edge probes).
    Mesh,
    /// 坎 — Agent traffic gate (virtual MCP tool pruning, bad-header strip, model contracts).
    AiPipe,
    /// 离 — Unified desktop portal directory & optimal-access resolver.
    Portal,
    /// 艮 — Unified log ledger (local units, tail files, probe logs, gateway pulses, diagnostics).
    Ledger,
    /// 兑 — AI control plane (`/cardo/mcp` L1 read / L2 plan / L3 apply & rollback).
    ControlMcp,
}

impl SlotKind {
    pub const fn all() -> [SlotKind; 8] {
        [
            Self::Identity,
            Self::VaultRef,
            Self::Ingress,
            Self::Mesh,
            Self::AiPipe,
            Self::Portal,
            Self::Ledger,
            Self::ControlMcp,
        ]
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::VaultRef => "vault_ref",
            Self::Ingress => "ingress",
            Self::Mesh => "mesh",
            Self::AiPipe => "ai_pipe",
            Self::Portal => "portal",
            Self::Ledger => "ledger",
            Self::ControlMcp => "control_mcp",
        }
    }

    pub const fn dual(self) -> Self {
        match self {
            Self::Identity => Self::VaultRef,
            Self::VaultRef => Self::Identity,
            Self::Ingress => Self::Mesh,
            Self::Mesh => Self::Ingress,
            Self::AiPipe => Self::Portal,
            Self::Portal => Self::AiPipe,
            Self::Ledger => Self::ControlMcp,
            Self::ControlMcp => Self::Ledger,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ReadConfig,
    ProposeConfig,
    ApplyConfig,
    ReadSecretsRef,
    ReadTelemetry,
    ReadLogs,
    WriteLogs,
    InspectTraffic,
    ModifyHeaders,
    EnforceToolPolicy,
    RouteModels,
    NetworkProbe,
    ReadTailscale,
    ManageUpdate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ModuleManifest {
    pub id: String,
    pub version: String,
    pub slot: SlotKind,
    pub sha256: String,
    pub ed25519_sig: String,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    pub description: String,
    #[serde(default)]
    pub builtin: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SlotHealth {
    #[default]
    Healthy,
    Degraded {
        reason: String,
    },
    Unhealthy {
        reason: String,
    },
}

impl SlotHealth {
    pub fn is_healthy(&self) -> bool {
        matches!(self, Self::Healthy)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotLifecycleState {
    #[default]
    Active,
    Staging,
    Draining,
    RolledBack,
    Disabled,
}

// ---------------------------------------------------------------------------
// Sandbox Guard (Default Deny-All Capability Enforcement)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("capability '{required:?}' denied for module '{module_id}' in slot '{slot:?}'")]
pub struct SandboxViolation {
    pub module_id: String,
    pub slot: SlotKind,
    pub required: Capability,
}

pub trait SandboxGuard: Send + Sync {
    fn module_id(&self) -> &str;
    fn slot(&self) -> SlotKind;
    fn granted_capabilities(&self) -> &[Capability];
    fn check_capability(&self, required: Capability) -> std::result::Result<(), SandboxViolation>;
}

impl Capability {
    #[inline]
    const fn bit(self) -> u32 {
        match self {
            Self::ReadConfig => 1 << 0,
            Self::ProposeConfig => 1 << 1,
            Self::ApplyConfig => 1 << 2,
            Self::ReadSecretsRef => 1 << 3,
            Self::ReadTelemetry => 1 << 4,
            Self::ReadLogs => 1 << 5,
            Self::WriteLogs => 1 << 6,
            Self::InspectTraffic => 1 << 7,
            Self::ModifyHeaders => 1 << 8,
            Self::EnforceToolPolicy => 1 << 9,
            Self::RouteModels => 1 << 10,
            Self::NetworkProbe => 1 << 11,
            Self::ReadTailscale => 1 << 12,
            Self::ManageUpdate => 1 << 13,
        }
    }
}

/// Concrete default Deny-All capability guard constructed from a verified `ModuleManifest`.
#[derive(Debug, Clone)]
pub struct CapabilityGuard {
    module_id: String,
    slot: SlotKind,
    granted_list: Vec<Capability>,
    granted_mask: u32,
}

impl CapabilityGuard {
    pub fn from_manifest(manifest: &ModuleManifest) -> Self {
        let granted_set: BTreeSet<Capability> = manifest.capabilities.iter().copied().collect();
        let mut granted_mask = 0u32;
        for cap in &granted_set {
            granted_mask |= cap.bit();
        }
        let granted_list: Vec<Capability> = granted_set.into_iter().collect();
        Self {
            module_id: manifest.id.clone(),
            slot: manifest.slot,
            granted_list,
            granted_mask,
        }
    }

    pub fn deny_all(module_id: impl Into<String>, slot: SlotKind) -> Self {
        Self {
            module_id: module_id.into(),
            slot,
            granted_list: Vec::new(),
            granted_mask: 0,
        }
    }
}

impl SandboxGuard for CapabilityGuard {
    fn module_id(&self) -> &str {
        &self.module_id
    }

    fn slot(&self) -> SlotKind {
        self.slot
    }

    fn granted_capabilities(&self) -> &[Capability] {
        &self.granted_list
    }

    #[inline]
    fn check_capability(&self, required: Capability) -> std::result::Result<(), SandboxViolation> {
        if (self.granted_mask & required.bit()) != 0 {
            Ok(())
        } else {
            Err(SandboxViolation {
                module_id: self.module_id.clone(),
                slot: self.slot,
                required,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Module Manifest Canonicalization & Signature Helpers
// ---------------------------------------------------------------------------

/// Deterministic canonical signing payload for a `ModuleManifest` (excludes `ed25519_sig`).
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

    let mut caps: Vec<Capability> = manifest.capabilities.clone();
    caps.sort();
    caps.dedup();

    let canonical = CanonicalManifest {
        id: &manifest.id,
        version: &manifest.version,
        slot: manifest.slot,
        sha256: &manifest.sha256,
        capabilities: caps,
        description: &manifest.description,
        builtin: manifest.builtin,
    };

    let mut out = b"cardo-manifest-v1:".to_vec();
    if let Ok(json) = serde_json::to_vec(&canonical) {
        out.extend_from_slice(&json);
    }
    out
}

/// Produces the hex Ed25519 signature for a `ModuleManifest`.
pub fn sign_manifest_hex(signing_key: &SigningKey, manifest: &ModuleManifest) -> String {
    let payload = canonical_manifest_bytes(manifest);
    sign_ed25519_hex(signing_key, &payload)
}

/// Validates manifest structure (`sha256` format + non-empty `id`/`version`) and
/// strictly verifies `manifest.ed25519_sig` against `pubkey_hex`.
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

// ---------------------------------------------------------------------------
// Associated Request / Decision DTOs for Bagua Traits
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sha256_hex;

    #[test]
    fn bagua_slots_are_eight_and_dual_involutive() {
        assert_eq!(SlotKind::all().len(), 8);
        for slot in SlotKind::all() {
            assert_eq!(slot.dual().dual(), slot);
            assert_ne!(slot.dual(), slot);
        }
    }

    #[test]
    fn capability_guard_is_default_deny_all() {
        let guard = CapabilityGuard::deny_all("third-party-mod", SlotKind::Portal);
        assert!(guard.check_capability(Capability::ReadConfig).is_err());
        assert!(guard.check_capability(Capability::ApplyConfig).is_err());

        let manifest = ModuleManifest {
            id: "builtin-portal".into(),
            version: "0.1.0".into(),
            slot: SlotKind::Portal,
            sha256: sha256_hex(b"builtin-portal"),
            ed25519_sig: String::new(),
            capabilities: vec![Capability::ReadConfig, Capability::NetworkProbe],
            description: "portal".into(),
            builtin: true,
        };
        let allowed = CapabilityGuard::from_manifest(&manifest);
        assert!(allowed.check_capability(Capability::ReadConfig).is_ok());
        assert!(allowed.check_capability(Capability::NetworkProbe).is_ok());
        assert!(allowed.check_capability(Capability::ApplyConfig).is_err());
    }
}
