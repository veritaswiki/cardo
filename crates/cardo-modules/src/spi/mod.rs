//! Unified hot-swappable `SecretProvider` & `IdentityProvider` SPI (Wave 5C PR-5.6-cardo).

pub mod clavis_oidc;
pub mod clavis_secret;
pub mod local_providers;
#[cfg(test)]
mod tests;

use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use cardo_core::ZeroizingString;
use cardo_core::config::{SecretRef, SecretRefKind};
use std::sync::Arc;
use std::time::Duration;

pub const MAX_SECRET_TTL_SECS: u64 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretResolutionOutcome {
    Resolved(ZeroizingString),
    PendingApproval {
        approval_id: String,
        message: String,
    },
}

#[async_trait]
pub trait SecretProvider: Send + Sync {
    fn provider_id(&self) -> &str;
    fn supports_kind(&self, kind: &SecretRefKind<'_>) -> bool;
    async fn health(&self) -> Result<()>;
    async fn resolve_secret(&self, uri: &SecretRef) -> Result<SecretResolutionOutcome>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcIdentityClaims {
    pub sub: String,
    pub email: Option<String>,
    pub cardo_roles: Vec<String>,
    pub scopes: Vec<String>,
}

#[async_trait]
pub trait IdentityProvider: Send + Sync {
    fn provider_id(&self) -> &str;
    async fn health(&self) -> Result<()>;
    async fn verify_bearer_jwt(&self, token: &str) -> Result<OidcIdentityClaims>;
}

/// Lock-free hot-swappable router for external `SecretProvider` backends.
pub struct SecretProviderRouter {
    primary: ArcSwap<Arc<dyn SecretProvider>>,
    fallback: Arc<dyn SecretProvider>,
}

impl SecretProviderRouter {
    pub fn new(primary: Arc<dyn SecretProvider>, fallback: Arc<dyn SecretProvider>) -> Self {
        Self {
            primary: ArcSwap::from_pointee(primary),
            fallback,
        }
    }

    pub fn active_provider_id(&self) -> String {
        self.primary.load().provider_id().to_string()
    }

    /// Atomically hot-swaps the active primary provider after verifying its health().
    pub async fn hot_swap(&self, next: Arc<dyn SecretProvider>) -> Result<()> {
        next.health().await?;
        self.primary.store(Arc::new(next));
        Ok(())
    }

    pub async fn resolve(&self, uri: &SecretRef) -> Result<SecretResolutionOutcome> {
        let kind = uri.parse_kind()?;
        let active = self.primary.load();
        if active.supports_kind(&kind) {
            return active.resolve_secret(uri).await;
        }
        if self.fallback.supports_kind(&kind) {
            return self.fallback.resolve_secret(uri).await;
        }
        bail!(
            "no registered SecretProvider supports URI scheme (active='{}', fallback='{}')",
            active.provider_id(),
            self.fallback.provider_id()
        )
    }
}

pub fn clamp_ttl_secs(ttl_secs: u64) -> Duration {
    Duration::from_secs(ttl_secs.clamp(1, MAX_SECRET_TTL_SECS))
}
