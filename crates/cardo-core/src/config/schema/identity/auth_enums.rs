use anyhow::bail;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthSchemeRequirement {
    #[default]
    #[serde(alias = "anonymous")]
    None,
    #[serde(alias = "bearer")]
    StaticBearer,
    AdminBearer,
    #[serde(alias = "admin")]
    AdminSession,
    AmpJwt,
    #[serde(rename = "oauth21", alias = "oauth")]
    OAuth21,
    #[serde(rename = "oauth21_or_bearer")]
    OAuth21OrBearer,
}

impl AuthSchemeRequirement {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::StaticBearer => "static_bearer",
            Self::AdminBearer => "admin_bearer",
            Self::AdminSession => "admin_session",
            Self::AmpJwt => "amp_jwt",
            Self::OAuth21 => "oauth21",
            Self::OAuth21OrBearer => "oauth21_or_bearer",
        }
    }

    pub const fn is_anonymous(self) -> bool {
        matches!(self, Self::None)
    }
}

impl fmt::Display for AuthSchemeRequirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuthSchemeRequirement {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "anonymous" => Ok(Self::None),
            "static_bearer" | "bearer" => Ok(Self::StaticBearer),
            "admin_bearer" => Ok(Self::AdminBearer),
            "admin_session" | "admin" => Ok(Self::AdminSession),
            "amp_jwt" => Ok(Self::AmpJwt),
            "oauth21" | "oauth" => Ok(Self::OAuth21),
            "oauth21_or_bearer" => Ok(Self::OAuth21OrBearer),
            other => bail!("unknown auth_scheme '{other}'"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamAuthMode {
    #[default]
    #[serde(alias = "strip")]
    None,
    BearerInject,
    HeaderInject,
    Passthrough,
}

impl UpstreamAuthMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::BearerInject => "bearer_inject",
            Self::HeaderInject => "header_inject",
            Self::Passthrough => "passthrough",
        }
    }
}

impl fmt::Display for UpstreamAuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UpstreamAuthMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "strip" => Ok(Self::None),
            "bearer_inject" => Ok(Self::BearerInject),
            "header_inject" => Ok(Self::HeaderInject),
            "passthrough" => Ok(Self::Passthrough),
            other => bail!("unknown upstream auth_mode '{other}'"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationMode {
    #[default]
    Open,
    InviteOnly,
    Disabled,
}

impl RegistrationMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InviteOnly => "invite_only",
            Self::Disabled => "disabled",
        }
    }
}

impl fmt::Display for RegistrationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RegistrationMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "invite_only" => Ok(Self::InviteOnly),
            "disabled" => Ok(Self::Disabled),
            other => bail!("unknown registration_mode '{other}'"),
        }
    }
}
