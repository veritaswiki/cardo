mod manifest;
mod sandbox;
mod slots;
#[cfg(test)]
mod tests;

pub use manifest::*;
pub use sandbox::*;
pub use slots::*;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotKind {
    Identity,
    VaultRef,
    Ingress,
    Mesh,
    AiPipe,
    Portal,
    Ledger,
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
#[repr(u8)]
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
