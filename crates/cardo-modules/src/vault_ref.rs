//! 坤 (`VaultRefSlot`) — Safe `env:` and `file:` (`0600`) secret reference
//! resolution with mtime-based in-memory caching and all-path redaction.
//!
//! Security invariant: error messages NEVER contain raw secret values, raw file
//! contents, or raw credential file paths.

use anyhow::{Result, bail};
use cardo_core::config::{SecretRef, SecretRefKind, VaultConfig};
use cardo_core::crypto::verify_mode_0600;
use cardo_core::module::{
    Capability, CapabilityGuard, ModuleManifest, SandboxGuard, SlotHealth, VaultRefSlot,
};
use cardo_core::redact::{
    compile_extra_patterns, redact_json_value_with_extra, redact_text_with_extra,
};
use regex::Regex;
use std::collections::HashMap;
use std::path::Path;
use std::sync::RwLock;
use std::time::SystemTime;

#[derive(Debug, Clone)]
struct CachedSecret {
    mtime: Option<SystemTime>,
    value: String,
}

/// Builtin 坤 (`VaultRefSlot`) implementation.
pub struct DefaultVaultRef {
    manifest: ModuleManifest,
    guard: CapabilityGuard,
    config: VaultConfig,
    extra_patterns: Vec<Regex>,
    health: SlotHealth,
    cache: RwLock<HashMap<String, CachedSecret>>,
}

impl DefaultVaultRef {
    pub fn new(manifest: ModuleManifest, config: VaultConfig) -> Self {
        let guard = CapabilityGuard::from_manifest(&manifest);
        let (extra_patterns, health) = match compile_extra_patterns(&config.extra_redact_patterns) {
            Ok(pats) => (pats, SlotHealth::Healthy),
            Err(_) => (
                Vec::new(),
                SlotHealth::Degraded {
                    reason: "invalid extra redaction pattern in vault config".to_string(),
                },
            ),
        };
        Self {
            manifest,
            guard,
            config,
            extra_patterns,
            health,
            cache: RwLock::new(HashMap::new()),
        }
    }

    fn resolve_file_secret(&self, secret_ref: &SecretRef, raw_path: &str) -> Result<String> {
        let path = Path::new(raw_path);
        let meta = std::fs::metadata(path)
            .map_err(|_| anyhow::anyhow!("secret file reference is unavailable"))?;

        if self.config.enforce_mode_0600 {
            if verify_mode_0600(path).is_err() {
                bail!("secret file reference failed strict 0600 permission policy");
            }
        } else if verify_mode_0600(path).is_err() {
            tracing::warn!(
                "secret file reference has group/world permissions; recommend chmod 0600"
            );
        }

        let cache_key = secret_ref.as_str();
        let mtime = meta.modified().ok();
        if let Ok(cache) = self.cache.read()
            && let Some(hit) = cache.get(cache_key)
            && hit.mtime == mtime
            && mtime.is_some()
        {
            return Ok(hit.value.clone());
        }

        let extracted = secret_ref.resolve(self.config.enforce_mode_0600)?;

        if let Ok(mut cache) = self.cache.write() {
            cache.insert(
                cache_key.to_string(),
                CachedSecret {
                    mtime,
                    value: extracted.clone(),
                },
            );
        }

        Ok(extracted)
    }
}

impl VaultRefSlot for DefaultVaultRef {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        self.health.clone()
    }

    fn resolve_secret(&self, secret_ref: &SecretRef) -> Result<String> {
        self.guard
            .check_capability(Capability::ReadSecretsRef)
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        match secret_ref.parse_kind()? {
            SecretRefKind::Env(_) => secret_ref.resolve(self.config.enforce_mode_0600),
            SecretRefKind::File { path, .. } => self.resolve_file_secret(secret_ref, path),
        }
    }

    fn resolve_named(&self, name: &str) -> Result<Option<String>> {
        let Some(secret_ref) = self.config.named_secrets.get(name) else {
            return Ok(None);
        };
        let resolved = self.resolve_secret(secret_ref)?;
        Ok(Some(resolved))
    }

    fn redact_text(&self, input: &str) -> String {
        redact_text_with_extra(input, &self.extra_patterns)
    }

    fn redact_json(&self, value: &mut serde_json::Value) {
        redact_json_value_with_extra(value, &self.extra_patterns);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardo_core::crypto::{sha256_hex, write_file_0600};
    use cardo_core::module::SlotKind;
    use std::collections::BTreeMap;

    fn test_manifest(caps: Vec<Capability>) -> ModuleManifest {
        ModuleManifest {
            id: "cardo.test.vault_ref".to_string(),
            version: "0.1.0".to_string(),
            slot: SlotKind::VaultRef,
            sha256: sha256_hex(b"vault"),
            ed25519_sig: String::new(),
            capabilities: caps,
            description: "test vault".to_string(),
            builtin: true,
        }
    }

    #[test]
    fn resolves_file_raw_json_env_enforces_0600_and_never_leaks_paths() {
        let dir = tempfile::tempdir().unwrap();
        let raw_path = dir.path().join("raw.secret");
        let json_path = dir.path().join("ovcli.conf");
        let env_path = dir.path().join("service.env");

        write_file_0600(&raw_path, b"  alpha_value_001 \n").unwrap();
        write_file_0600(
            &json_path,
            br#"{"api_key":"json_secret_002","nested":{"k":"nested_val"}}"#,
        )
        .unwrap();
        write_file_0600(
            &env_path,
            b"# comment\nexport MCP_TOKEN=\"env_secret_003\"\nOTHER=1\n",
        )
        .unwrap();

        let mut named = BTreeMap::new();
        named.insert(
            "ov_key".to_string(),
            SecretRef::new(format!("file:{}#json:api_key", json_path.display())),
        );
        let cfg = VaultConfig {
            enforce_mode_0600: true,
            extra_redact_patterns: vec!["CARDO_CUSTOM_[0-9]{6}".to_string()],
            named_secrets: named,
        };
        let vault = DefaultVaultRef::new(
            test_manifest(vec![Capability::ReadConfig, Capability::ReadSecretsRef]),
            cfg,
        );

        let raw_ref = SecretRef::new(format!("file:{}", raw_path.display()));
        assert_eq!(vault.resolve_secret(&raw_ref).unwrap(), "alpha_value_001");
        // Second read hits mtime cache
        assert_eq!(vault.resolve_secret(&raw_ref).unwrap(), "alpha_value_001");

        assert_eq!(
            vault.resolve_named("ov_key").unwrap().as_deref(),
            Some("json_secret_002")
        );
        assert_eq!(vault.resolve_named("missing").unwrap(), None);

        let nested_ref = SecretRef::new(format!("file:{}#json:nested.k", json_path.display()));
        assert_eq!(vault.resolve_secret(&nested_ref).unwrap(), "nested_val");

        let env_ref = SecretRef::new(format!("file:{}#env:MCP_TOKEN", env_path.display()));
        assert_eq!(vault.resolve_secret(&env_ref).unwrap(), "env_secret_003");

        // Missing file error must NEVER leak raw file path
        let missing_path = dir.path().join("does-not-exist-secret.key");
        let missing_ref = SecretRef::new(format!("file:{}", missing_path.display()));
        let err = vault.resolve_secret(&missing_ref).unwrap_err();
        assert!(
            !err.to_string()
                .contains(&missing_path.display().to_string())
        );

        // Overly permissive mode 0644 fails when enforce_mode_0600=true without leaking path
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&raw_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let perm_err = vault.resolve_secret(&raw_ref).unwrap_err();
            assert!(perm_err.to_string().contains("0600"));
            assert!(
                !perm_err
                    .to_string()
                    .contains(&raw_path.display().to_string())
            );
        }

        // Extra redaction patterns applied cleanly to text and JSON
        let clean = vault.redact_text("leak=CARDO_CUSTOM_123456 ok");
        assert!(!clean.contains("123456"));
        assert!(clean.contains("[REDACTED_CUSTOM]"));

        let mut val = serde_json::json!({
            "note": "code CARDO_CUSTOM_654321",
            "token": "raw_hidden_token"
        });
        vault.redact_json(&mut val);
        assert_eq!(val["token"], "[REDACTED]");
        assert_eq!(val["note"], "code [REDACTED_CUSTOM]");
    }

    #[test]
    fn capability_sandbox_blocks_vault_without_read_secrets_grant() {
        let dir = tempfile::tempdir().unwrap();
        let raw_path = dir.path().join("locked.secret");
        write_file_0600(&raw_path, b"secret_val").unwrap();

        let vault = DefaultVaultRef::new(
            test_manifest(vec![Capability::ReadConfig]),
            VaultConfig::default(),
        );
        let err = vault
            .resolve_secret(&SecretRef::new(format!("file:{}", raw_path.display())))
            .unwrap_err();
        assert!(err.to_string().contains("ReadSecretsRef"));
    }
}
