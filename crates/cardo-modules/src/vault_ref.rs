use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use cardo_core::ZeroizingString;
use cardo_core::config::{SecretFileExtractor, SecretRef, SecretRefKind, VaultConfig};
use cardo_core::module::{
    Capability, CapabilityGuard, ModuleManifest, SandboxGuard, SlotHealth, VaultRefSlot,
};
use cardo_core::redact::{
    compile_extra_patterns, redact_json_value_with_extra, redact_text_with_extra,
};
use regex::Regex;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

pub const DEFAULT_STAT_COOLDOWN: Duration = Duration::from_millis(500);
pub const MAX_VAULT_CACHE_ENTRIES: usize = 256;
pub const MAX_SECRET_FILE_BYTES: u64 = 256 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    mtime: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileIdentity {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                mtime: meta.modified().ok(),
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                mtime: meta.modified().ok(),
            }
        }
    }
}

#[derive(Clone)]
struct CachedSecret {
    key: String,
    identity: FileIdentity,
    expires_at: Instant,
    value: ZeroizingString,
}

impl std::fmt::Debug for CachedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedSecret")
            .field("key", &"[REDACTED]")
            .field("mtime", &self.identity.mtime)
            .field("expires_at", &self.expires_at)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

fn metadata_has_strict_0600(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o077) == 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

fn extract_secret_from_text(
    content: &str,
    extractor: Option<SecretFileExtractor<'_>>,
) -> Result<String> {
    match extractor {
        Some(SecretFileExtractor::JsonKey(dot_path)) => {
            let root: serde_json::Value = serde_json::from_str(content)
                .map_err(|_| anyhow::anyhow!("secret file reference contains invalid json"))?;
            let mut cur = &root;
            for segment in dot_path.split('.') {
                let Some(next) = cur.get(segment) else {
                    bail!("secret key not found in secret file reference");
                };
                cur = next;
            }
            let extracted = match cur {
                serde_json::Value::String(s) => s.trim().to_string(),
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::Bool(b) => b.to_string(),
                _ => bail!("secret key in secret file reference has unsupported type"),
            };
            if extracted.is_empty() {
                bail!("secret file reference value is empty");
            }
            Ok(extracted)
        }
        Some(SecretFileExtractor::EnvKey(target_key)) => {
            for raw_line in content.lines() {
                let line = raw_line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let line = line
                    .strip_prefix("export ")
                    .or_else(|| line.strip_prefix("export\t"))
                    .map(str::trim_start)
                    .unwrap_or(line);
                let Some((k, v)) = line.split_once('=') else {
                    continue;
                };
                if k.trim() != target_key {
                    continue;
                }
                let trimmed = v.trim();
                let unquoted = trimmed
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| {
                        trimmed
                            .strip_prefix('\'')
                            .and_then(|s| s.strip_suffix('\''))
                    })
                    .unwrap_or(trimmed);
                if unquoted.is_empty() {
                    bail!("secret file reference value is empty");
                }
                return Ok(unquoted.to_string());
            }
            bail!("secret key not found in secret file reference");
        }
        None | Some(_) => {
            let trimmed = content.trim();
            if trimmed.is_empty() {
                bail!("secret file reference is empty");
            }
            Ok(trimmed.to_string())
        }
    }
}

pub struct DefaultVaultRef {
    manifest: ModuleManifest,
    guard: CapabilityGuard,
    config: VaultConfig,
    extra_patterns: Vec<Regex>,
    health: SlotHealth,
    stat_cooldown: Duration,
    fast_cache: ArcSwap<Vec<CachedSecret>>,
    cache_writer: Mutex<Vec<CachedSecret>>,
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
            stat_cooldown: DEFAULT_STAT_COOLDOWN,
            fast_cache: ArcSwap::from_pointee(Vec::new()),
            cache_writer: Mutex::new(Vec::new()),
        }
    }

    pub fn with_stat_cooldown(mut self, cooldown: Duration) -> Self {
        self.stat_cooldown = cooldown;
        self
    }

    fn evict_cache_key(&self, cache_key: &str) {
        if let Ok(mut entries) = self.cache_writer.lock() {
            let before = entries.len();
            entries.retain(|e| e.key != cache_key);
            if entries.len() != before {
                self.fast_cache.store(Arc::new(entries.clone()));
            }
        }
    }

    fn resolve_file_secret(
        &self,
        secret_ref: &SecretRef,
        raw_path: &str,
        extractor: Option<SecretFileExtractor<'_>>,
    ) -> Result<String> {
        let cache_key = secret_ref.as_str();
        let now = Instant::now();

        let path = Path::new(raw_path);
        let link_meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(_) => {
                self.evict_cache_key(cache_key);
                bail!("secret file reference is unavailable");
            }
        };
        if !link_meta.file_type().is_file() {
            self.evict_cache_key(cache_key);
            bail!("secret file reference must be a regular file");
        }

        if !metadata_has_strict_0600(&link_meta) {
            if self.config.enforce_mode_0600 {
                self.evict_cache_key(cache_key);
                bail!("secret file reference failed strict 0600 permission policy");
            }
            tracing::warn!(
                "secret file reference has group/world permissions; recommend chmod 0600"
            );
        }

        let identity = FileIdentity::from_metadata(&link_meta);
        let expires_at = now + self.stat_cooldown;
        if identity.mtime.is_some()
            && let Ok(mut entries) = self.cache_writer.lock()
            && let Some(hit) = entries.iter_mut().find(|e| e.key == cache_key)
            && hit.identity == identity
        {
            hit.expires_at = expires_at;
            let val = hit.value.as_str().to_string();
            self.fast_cache.store(Arc::new(entries.clone()));
            return Ok(val);
        }

        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(_) => {
                self.evict_cache_key(cache_key);
                bail!("secret file reference is unavailable");
            }
        };
        let opened_meta = match file.metadata() {
            Ok(m) => m,
            Err(_) => {
                self.evict_cache_key(cache_key);
                bail!("secret file reference is unavailable");
            }
        };
        if !opened_meta.file_type().is_file() {
            self.evict_cache_key(cache_key);
            bail!("secret file reference must be a regular file");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if link_meta.dev() != opened_meta.dev() || link_meta.ino() != opened_meta.ino() {
                self.evict_cache_key(cache_key);
                bail!("secret file reference changed concurrently during open");
            }
        }
        if !metadata_has_strict_0600(&opened_meta) && self.config.enforce_mode_0600 {
            self.evict_cache_key(cache_key);
            bail!("secret file reference failed strict 0600 permission policy");
        }

        let mut bytes = Vec::new();
        if file
            .take(MAX_SECRET_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .is_err()
        {
            self.evict_cache_key(cache_key);
            bail!("secret file reference is unavailable");
        }
        if bytes.len() as u64 > MAX_SECRET_FILE_BYTES {
            self.evict_cache_key(cache_key);
            bail!("secret file reference exceeds maximum size limit");
        }
        let content_str = match String::from_utf8(bytes) {
            Ok(s) => ZeroizingString::new(s),
            Err(_) => {
                self.evict_cache_key(cache_key);
                bail!("secret file reference is not valid utf-8");
            }
        };
        let extracted = match extract_secret_from_text(content_str.as_str(), extractor) {
            Ok(v) => v,
            Err(err) => {
                self.evict_cache_key(cache_key);
                return Err(err);
            }
        };

        let opened_identity = FileIdentity::from_metadata(&opened_meta);
        if let Ok(mut entries) = self.cache_writer.lock() {
            if let Some(hit) = entries.iter_mut().find(|e| e.key == cache_key) {
                hit.identity = opened_identity;
                hit.expires_at = expires_at;
                hit.value = ZeroizingString::new(extracted.clone());
            } else {
                if entries.len() >= MAX_VAULT_CACHE_ENTRIES {
                    entries.retain(|e| now < e.expires_at);
                }
                while entries.len() >= MAX_VAULT_CACHE_ENTRIES {
                    if let Some((oldest_idx, _)) =
                        entries.iter().enumerate().min_by_key(|(_, e)| e.expires_at)
                    {
                        entries.swap_remove(oldest_idx);
                    } else {
                        break;
                    }
                }
                entries.push(CachedSecret {
                    key: cache_key.to_string(),
                    identity: opened_identity,
                    expires_at,
                    value: ZeroizingString::new(extracted.clone()),
                });
            }
            self.fast_cache.store(Arc::new(entries.clone()));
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

        if !self.stat_cooldown.is_zero() {
            let key = secret_ref.as_str();
            let snap = self.fast_cache.load();
            for entry in snap.iter() {
                if entry.key == key {
                    if Instant::now() < entry.expires_at {
                        return Ok(entry.value.as_str().to_string());
                    }
                    break;
                }
            }
        }

        match secret_ref.parse_kind()? {
            SecretRefKind::Env(_) => secret_ref.resolve(self.config.enforce_mode_0600),
            SecretRefKind::File { path, extractor } => {
                self.resolve_file_secret(secret_ref, path, Some(extractor))
            }
            SecretRefKind::Vault { path } => self.resolve_file_secret(secret_ref, path, None),
            SecretRefKind::Clavis { .. }
            | SecretRefKind::OnePassword { .. }
            | SecretRefKind::Bitwarden { .. } => {
                bail!("unsupported secret URI scheme; only env:, file:, and vault:// are supported")
            }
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
        )
        .with_stat_cooldown(Duration::ZERO);

        let raw_ref = SecretRef::new(format!("file:{}", raw_path.display()));
        assert_eq!(vault.resolve_secret(&raw_ref).unwrap(), "alpha_value_001");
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

        let missing_path = dir.path().join("does-not-exist-secret.key");
        let missing_ref = SecretRef::new(format!("file:{}", missing_path.display()));
        let err = vault.resolve_secret(&missing_ref).unwrap_err();
        assert!(
            !err.to_string()
                .contains(&missing_path.display().to_string())
        );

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

    #[test]
    fn stat_cooldown_serves_cached_value_and_revalidates_rotation_and_0600_after_ttl() {
        let dir = tempfile::tempdir().unwrap();
        let secret_path = dir.path().join("rotatable.key");
        write_file_0600(&secret_path, b"secret-v1\n").unwrap();

        let vault = DefaultVaultRef::new(
            test_manifest(vec![Capability::ReadConfig, Capability::ReadSecretsRef]),
            VaultConfig::default(),
        )
        .with_stat_cooldown(Duration::from_millis(30));

        let sref = SecretRef::new(format!("file:{}", secret_path.display()));
        assert_eq!(vault.resolve_secret(&sref).unwrap(), "secret-v1");

        std::thread::sleep(Duration::from_millis(45));
        write_file_0600(&secret_path, b"secret-v2\n").unwrap();
        assert_eq!(vault.resolve_secret(&sref).unwrap(), "secret-v2");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            std::thread::sleep(Duration::from_millis(45));
            let err = vault.resolve_secret(&sref).unwrap_err();
            assert!(err.to_string().contains("0600"));
        }
    }

    #[test]
    fn cached_secret_debug_redacts_key_and_value() {
        let entry = CachedSecret {
            key: "file:/var/private/super_secret_path.key".to_string(),
            identity: FileIdentity {
                mtime: Some(SystemTime::UNIX_EPOCH),
                #[cfg(unix)]
                dev: 1,
                #[cfg(unix)]
                ino: 2,
            },
            expires_at: Instant::now() + Duration::from_secs(60),
            value: ZeroizingString::new("ultra_sensitive_token_987654"),
        };
        let rendered = format!("{entry:?}");
        assert!(!rendered.contains("super_secret_path.key"));
        assert!(!rendered.contains("ultra_sensitive_token_987654"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn vault_cache_enforces_max_entries_bound_and_evicts_expired_or_earliest() {
        let dir = tempfile::tempdir().unwrap();
        let vault = DefaultVaultRef::new(
            test_manifest(vec![Capability::ReadConfig, Capability::ReadSecretsRef]),
            VaultConfig::default(),
        )
        .with_stat_cooldown(Duration::from_secs(60));

        let total_files = MAX_VAULT_CACHE_ENTRIES + 16;
        for idx in 0..total_files {
            let path = dir.path().join(format!("secret_{idx}.key"));
            let val = format!("val_{idx}");
            write_file_0600(&path, val.as_bytes()).unwrap();
            let sref = SecretRef::new(format!("file:{}", path.display()));
            assert_eq!(vault.resolve_secret(&sref).unwrap(), val);
            assert!(vault.fast_cache.load().len() <= MAX_VAULT_CACHE_ENTRIES);
        }
        assert_eq!(vault.fast_cache.load().len(), MAX_VAULT_CACHE_ENTRIES);

        let short_vault = DefaultVaultRef::new(
            test_manifest(vec![Capability::ReadConfig, Capability::ReadSecretsRef]),
            VaultConfig::default(),
        )
        .with_stat_cooldown(Duration::from_millis(10));
        for idx in 0..MAX_VAULT_CACHE_ENTRIES {
            let path = dir.path().join(format!("secret_{idx}.key"));
            let sref = SecretRef::new(format!("file:{}", path.display()));
            let _ = short_vault.resolve_secret(&sref).unwrap();
        }
        assert_eq!(short_vault.fast_cache.load().len(), MAX_VAULT_CACHE_ENTRIES);
        std::thread::sleep(Duration::from_millis(25));
        let fresh_path = dir
            .path()
            .join(format!("secret_{MAX_VAULT_CACHE_ENTRIES}.key"));
        let fresh_ref = SecretRef::new(format!("file:{}", fresh_path.display()));
        let _ = short_vault.resolve_secret(&fresh_ref).unwrap();
        assert_eq!(short_vault.fast_cache.load().len(), 1);
    }

    #[test]
    fn unsupported_external_uri_schemes_fail_closed() {
        let vault = DefaultVaultRef::new(
            test_manifest(vec![Capability::ReadConfig, Capability::ReadSecretsRef]),
            VaultConfig::default(),
        );
        let expected =
            "unsupported secret URI scheme; only env:, file:, and vault:// are supported";
        for uri in [
            "clavis://openai/api_key?mode=lease",
            "op://Private/OpenAI/credential",
            "bw://openai-item/password",
        ] {
            let err = vault.resolve_secret(&SecretRef::new(uri)).unwrap_err();
            assert_eq!(err.to_string(), expected);
        }
    }

    #[test]
    fn rejects_symlink_directory_fifo_and_oversized_secret_files_without_leaking_paths() {
        let dir = tempfile::tempdir().unwrap();
        let vault = DefaultVaultRef::new(
            test_manifest(vec![Capability::ReadConfig, Capability::ReadSecretsRef]),
            VaultConfig::default(),
        )
        .with_stat_cooldown(Duration::ZERO);

        let dir_ref = SecretRef::new(format!("file:{}", dir.path().display()));
        let dir_err = vault.resolve_secret(&dir_ref).unwrap_err().to_string();
        assert!(dir_err.contains("regular file"));
        assert!(!dir_err.contains(&dir.path().display().to_string()));

        let oversized_path = dir.path().join("oversized.secret");
        let oversized_bytes = vec![b's'; usize::try_from(MAX_SECRET_FILE_BYTES + 1).unwrap()];
        write_file_0600(&oversized_path, &oversized_bytes).unwrap();
        let oversized_ref = SecretRef::new(format!("file:{}", oversized_path.display()));
        let size_err = vault
            .resolve_secret(&oversized_ref)
            .unwrap_err()
            .to_string();
        assert!(size_err.contains("maximum size limit"));
        assert!(!size_err.contains(&oversized_path.display().to_string()));

        #[cfg(unix)]
        {
            let target_path = dir.path().join("real.secret");
            write_file_0600(&target_path, b"real_secret_value\n").unwrap();
            let link_path = dir.path().join("link.secret");
            std::os::unix::fs::symlink(&target_path, &link_path).unwrap();
            let link_ref = SecretRef::new(format!("file:{}", link_path.display()));
            let link_err = vault.resolve_secret(&link_ref).unwrap_err().to_string();
            assert!(link_err.contains("regular file"));
            assert!(!link_err.contains(&link_path.display().to_string()));
            assert!(!link_err.contains("real_secret_value"));

            let fifo_path = dir.path().join("named.fifo");
            #[allow(clippy::disallowed_methods)]
            let mkfifo_status = std::process::Command::new("mkfifo")
                .arg(&fifo_path)
                .status();
            if let Ok(status) = mkfifo_status
                && status.success()
            {
                let fifo_ref = SecretRef::new(format!("file:{}", fifo_path.display()));
                let fifo_err = vault.resolve_secret(&fifo_ref).unwrap_err().to_string();
                assert!(fifo_err.contains("regular file"));
                assert!(!fifo_err.contains(&fifo_path.display().to_string()));
            }
        }
    }
}
