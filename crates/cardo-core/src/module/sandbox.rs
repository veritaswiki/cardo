use super::{Capability, ModuleManifest, SlotKind};
use thiserror::Error;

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
        1u32 << (self as u32)
    }
}

#[derive(Debug, Clone)]
pub struct CapabilityGuard {
    module_id: String,
    slot: SlotKind,
    granted_list: Vec<Capability>,
    granted_mask: u32,
}

impl CapabilityGuard {
    pub fn from_manifest(manifest: &ModuleManifest) -> Self {
        let mut granted_list = manifest.capabilities.clone();
        granted_list.sort();
        granted_list.dedup();
        let granted_mask = granted_list
            .iter()
            .fold(0u32, |mask, &cap| mask | cap.bit());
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
