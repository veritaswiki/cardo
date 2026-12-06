//! Local `env:`/`file:`/`vault://` and CLI (`op://` / `bw://`) SecretProvider adapters.

use super::{SecretProvider, SecretResolutionOutcome};
use anyhow::{Result, bail};
use async_trait::async_trait;
use cardo_core::ZeroizingString;
use cardo_core::config::{SecretRef, SecretRefKind};
use cardo_core::exec::run_cmd_with_allowlist;

pub struct LocalVaultSecretProvider {
    enforce_0600: bool,
}

impl LocalVaultSecretProvider {
    pub fn new(enforce_0600: bool) -> Self {
        Self { enforce_0600 }
    }
}

#[async_trait]
impl SecretProvider for LocalVaultSecretProvider {
    fn provider_id(&self) -> &str {
        "local-vault"
    }

    fn supports_kind(&self, kind: &SecretRefKind<'_>) -> bool {
        matches!(
            kind,
            SecretRefKind::Env(_) | SecretRefKind::File { .. } | SecretRefKind::Vault { .. }
        )
    }

    async fn health(&self) -> Result<()> {
        Ok(())
    }

    async fn resolve_secret(&self, uri: &SecretRef) -> Result<SecretResolutionOutcome> {
        match uri.parse_kind()? {
            SecretRefKind::Env(_) | SecretRefKind::File { .. } => {
                let raw = uri.resolve(self.enforce_0600)?;
                Ok(SecretResolutionOutcome::Resolved(ZeroizingString::new(raw)))
            }
            SecretRefKind::Vault { path } => {
                let mapped = SecretRef::new(format!("file:{path}"));
                let raw = mapped.resolve(self.enforce_0600)?;
                Ok(SecretResolutionOutcome::Resolved(ZeroizingString::new(raw)))
            }
            _ => bail!("LocalVaultSecretProvider only supports env:, file:, and vault://"),
        }
    }
}

/// Resolves `op://` (1Password CLI) and `bw://` (Bitwarden CLI) strictly via
/// `cardo_core::exec::run_cmd_with_allowlist` with hard timeout and zero shell.
pub struct CliSecretProvider {
    timeout_secs: u64,
}

impl CliSecretProvider {
    pub fn new(timeout_secs: u64) -> Self {
        Self {
            timeout_secs: timeout_secs.clamp(1, 15),
        }
    }
}

#[async_trait]
impl SecretProvider for CliSecretProvider {
    fn provider_id(&self) -> &str {
        "cli-secret-op-bw"
    }

    fn supports_kind(&self, kind: &SecretRefKind<'_>) -> bool {
        matches!(
            kind,
            SecretRefKind::OnePassword { .. } | SecretRefKind::Bitwarden { .. }
        )
    }

    async fn health(&self) -> Result<()> {
        Ok(())
    }

    async fn resolve_secret(&self, uri: &SecretRef) -> Result<SecretResolutionOutcome> {
        match uri.parse_kind()? {
            SecretRefKind::OnePassword { reference } => {
                let full_ref = format!("op://{reference}");
                let out = run_cmd_with_allowlist(
                    "op",
                    &["read", full_ref.as_str()],
                    None,
                    self.timeout_secs,
                    &["op", "bw"],
                )
                .await
                .map_err(|_| anyhow::anyhow!("1Password CLI execution failed"))?;
                if out.status_code != 0 {
                    bail!("1Password CLI returned non-zero exit status");
                }
                let trimmed = out.stdout.trim().to_string();
                if trimmed.is_empty() {
                    bail!("1Password CLI returned empty secret");
                }
                Ok(SecretResolutionOutcome::Resolved(ZeroizingString::new(
                    trimmed,
                )))
            }
            SecretRefKind::Bitwarden { reference } => {
                let (item, field) = reference
                    .split_once('/')
                    .ok_or_else(|| anyhow::anyhow!("invalid bw:// reference"))?;
                let out = run_cmd_with_allowlist(
                    "bw",
                    &["get", field, item],
                    None,
                    self.timeout_secs,
                    &["op", "bw"],
                )
                .await
                .map_err(|_| anyhow::anyhow!("Bitwarden CLI execution failed"))?;
                if out.status_code != 0 {
                    bail!("Bitwarden CLI returned non-zero exit status");
                }
                let trimmed = out.stdout.trim().to_string();
                if trimmed.is_empty() {
                    bail!("Bitwarden CLI returned empty secret");
                }
                Ok(SecretResolutionOutcome::Resolved(ZeroizingString::new(
                    trimmed,
                )))
            }
            _ => bail!("CliSecretProvider only supports op:// and bw://"),
        }
    }
}
