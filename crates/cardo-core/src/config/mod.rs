mod diff;
mod schema;
mod secret_ref;
mod validate;

pub use diff::{ConfigDiff, ConfigDiffChange, ConfigDiffEntry, diff_configs};
pub use schema::{
    AccountsConfig, AiPipeConfig, AiUpstreamConfig, AmpJwtConfig, AuthSchemeRequirement,
    CardoConfig, ControlMcpConfig, ExternalOAuthKind, ExternalOAuthProviderConfig, IdentityConfig,
    IngressConfig, IngressRouteConfig, LedgerConfig, LogFileSource, McpProfileConfig, MeshConfig,
    MeshNodeConfig, ModelAliasConfig, OAuth21Config, OutboundConfig, OutboundLane, PortalConfig,
    PortalGroupConfig, PortalServiceConfig, RegistrationMode, ServerConfig, StaticBearerClient,
    UpdateConfig, UpstreamAuthMode, VaultConfig, classify_outbound_lane,
};
pub use secret_ref::{ClavisLeaseMode, SecretFileExtractor, SecretRef, SecretRefKind};
pub use validate::{ValidationReport, validate_bind_host};

use crate::crypto::{ensure_dir_0700, sha256_hex, write_file_0600};
use anyhow::{Context, Result, bail};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAX_CONFIG_FILE_BYTES: u64 = 2 * 1024 * 1024;

pub fn build_upstream_auth_header(
    auth_mode: UpstreamAuthMode,
    auth_header: Option<&str>,
    secret: Option<&str>,
) -> Option<(String, String)> {
    let secret = secret.map(str::trim).filter(|s| !s.is_empty())?;
    match auth_mode {
        UpstreamAuthMode::BearerInject => {
            let header_name = auth_header
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Authorization")
                .to_string();
            Some((header_name, format!("Bearer {secret}")))
        }
        UpstreamAuthMode::HeaderInject => {
            let header_name = auth_header
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("X-Api-Key")
                .to_string();
            Some((header_name, secret.to_string()))
        }
        UpstreamAuthMode::None | UpstreamAuthMode::Passthrough => None,
    }
}

pub fn normalize_route_path_str(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() > 1 {
        let stripped = trimmed.trim_end_matches('/');
        if stripped.is_empty() { "/" } else { stripped }
    } else {
        trimmed
    }
}

pub fn normalize_route_path(raw: &str) -> String {
    normalize_route_path_str(raw).to_string()
}

pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let norm_path = normalize_route_path_str(path);
    let norm_prefix = normalize_route_path_str(prefix);
    if norm_prefix.is_empty() {
        return false;
    }
    if norm_prefix == "/" {
        return norm_path.starts_with('/');
    }
    norm_path
        .strip_prefix(norm_prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

pub fn resolve_data_path(data_dir: &Path, configured: &str) -> PathBuf {
    let raw = Path::new(configured.trim());
    if raw.is_absolute() {
        return raw.to_path_buf();
    }
    if let Ok(stripped) = raw.strip_prefix("./data") {
        return if stripped.as_os_str().is_empty() {
            data_dir.to_path_buf()
        } else {
            data_dir.join(stripped)
        };
    }
    if let Ok(stripped) = raw.strip_prefix("data") {
        return if stripped.as_os_str().is_empty() {
            data_dir.to_path_buf()
        } else {
            data_dir.join(stripped)
        };
    }
    data_dir.join(raw.strip_prefix("./").unwrap_or(raw))
}

impl CardoConfig {
    pub fn load_from_yaml_str(raw: &str) -> Result<Self> {
        let cfg: Self = serde_yaml::from_str(raw).context("failed to parse Cardo YAML config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load_from_file(path: &Path) -> Result<Self> {
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("failed inspecting config file {}", path.display()))?;
        if !meta.file_type().is_file() {
            bail!(
                "refusing to load non-regular config file {}",
                path.display()
            );
        }
        let file = File::open(path)
            .with_context(|| format!("failed opening config file {}", path.display()))?;
        let file_meta = file
            .metadata()
            .with_context(|| format!("failed inspecting opened config file {}", path.display()))?;
        if !file_meta.file_type().is_file() {
            bail!(
                "refusing to load non-regular config file {}",
                path.display()
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.ino() != file_meta.ino() || meta.dev() != file_meta.dev() {
                bail!("config file changed during open {}", path.display());
            }
        }
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("failed reading config file {}", path.display()))?;
        if bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
            bail!(
                "config file {} exceeds maximum size of {} bytes",
                path.display(),
                MAX_CONFIG_FILE_BYTES
            );
        }
        let raw = String::from_utf8(bytes)
            .with_context(|| format!("config file {} is not valid UTF-8", path.display()))?;
        Self::load_from_yaml_str(&raw)
            .with_context(|| format!("invalid config in {}", path.display()))
    }

    pub fn to_yaml_string(&self) -> Result<String> {
        serde_yaml::to_string(self).context("failed serializing CardoConfig to YAML")
    }

    pub fn canonical_sha256(&self) -> Result<String> {
        let val = serde_json::to_value(self).context("failed serializing config to JSON")?;
        let bytes = serde_json::to_vec(&val).context("failed encoding canonical JSON")?;
        Ok(sha256_hex(&bytes))
    }
}

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn list_config_backups(data_dir: &Path) -> Vec<PathBuf> {
    let backup_dir = data_dir.join("backups");
    let Ok(entries) = std::fs::read_dir(&backup_dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file())
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("snapshot-") && n.ends_with(".yaml"))
        })
        .collect();
    files.sort();
    files
}

pub fn write_config_backup(
    data_dir: &Path,
    cfg: &CardoConfig,
    sha: &str,
    max_backups: usize,
) -> Result<PathBuf> {
    let backup_dir = data_dir.join("backups");
    ensure_dir_0700(&backup_dir)?;
    let yaml = cfg.to_yaml_string()?;
    let ts_ms = chrono::Utc::now().timestamp_millis();
    let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let sha_short: String = sha.chars().take(12).collect();
    let file_name = format!("snapshot-{ts_ms:016}-{seq:06}-{sha_short}.yaml");
    let path = backup_dir.join(file_name);
    write_file_0600(&path, yaml.as_bytes())?;

    let keep = max_backups.max(1);
    let mut all = list_config_backups(data_dir);
    if all.len() > keep {
        let remove_count = all.len() - keep;
        for old in all.drain(0..remove_count) {
            let _ = std::fs::remove_file(old);
        }
    }
    Ok(path)
}

pub fn consume_config_backup(path: &Path) -> Result<PathBuf> {
    let backup_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("backup");
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed inspecting backup {backup_name}"))?;
    if !meta.file_type().is_file() {
        bail!("refusing to consume non-regular backup {backup_name}");
    }
    let archived = path.with_extension("yaml.restored");
    std::fs::rename(path, &archived)
        .with_context(|| format!("failed archiving restored backup {backup_name}"))?;
    Ok(archived)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_validates_cleanly() {
        let cfg = CardoConfig::default();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn secret_ref_rejects_plaintext_and_accepts_env_and_file() {
        assert!(
            SecretRef::new("env:CARDO_ADMIN_TOKEN")
                .validate("test")
                .is_ok()
        );
        assert!(
            SecretRef::new("file:/run/secrets/cardo.token")
                .validate("test")
                .is_ok()
        );
        assert!(
            SecretRef::new("file:/etc/cardo/ovcli.conf#json:api_key")
                .validate("test")
                .is_ok()
        );
        assert!(
            SecretRef::new("file:/etc/cardo/magpie.env#env:MCP_TOKEN")
                .validate("test")
                .is_ok()
        );
        assert!(
            SecretRef::new("raw_secret_value_123")
                .validate("test")
                .is_err()
        );
        assert!(SecretRef::new("env:bad-name").validate("test").is_err());
        assert!(SecretRef::new("file:").validate("test").is_err());
    }

    #[test]
    fn bind_host_guard_blocks_wildcards_and_public_ips() {
        assert!(validate_bind_host("127.0.0.1").is_ok());
        assert!(validate_bind_host("::1").is_ok());
        assert!(validate_bind_host("localhost").is_ok());
        assert!(validate_bind_host("100.64.0.10").is_ok());
        assert!(validate_bind_host("192.168.1.20").is_ok());
        assert!(validate_bind_host("fd7a:115c:a1e0::1").is_ok());

        assert!(validate_bind_host("0.0.0.0").is_err());
        assert!(validate_bind_host("::").is_err());
        assert!(validate_bind_host("[::]").is_err());
        assert!(validate_bind_host("*").is_err());
        assert!(validate_bind_host("8.8.8.8").is_err());
    }

    #[test]
    fn typed_auth_enums_preserve_aliases_and_reject_unknown_typos() {
        assert_eq!(
            serde_yaml::from_str::<AuthSchemeRequirement>("\"anonymous\"").unwrap(),
            AuthSchemeRequirement::None
        );
        assert_eq!(
            serde_yaml::from_str::<AuthSchemeRequirement>("\"bearer\"").unwrap(),
            AuthSchemeRequirement::StaticBearer
        );
        assert_eq!(
            serde_yaml::from_str::<AuthSchemeRequirement>("\"admin\"").unwrap(),
            AuthSchemeRequirement::AdminSession
        );
        assert_eq!(
            serde_yaml::from_str::<AuthSchemeRequirement>("\"admin_bearer\"").unwrap(),
            AuthSchemeRequirement::AdminBearer
        );
        assert_eq!(
            serde_yaml::from_str::<AuthSchemeRequirement>("\"oauth\"").unwrap(),
            AuthSchemeRequirement::OAuth21
        );
        assert_eq!(
            serde_yaml::from_str::<AuthSchemeRequirement>("\"oauth21\"").unwrap(),
            AuthSchemeRequirement::OAuth21
        );
        assert_eq!(
            serde_yaml::from_str::<AuthSchemeRequirement>("\"oauth21_or_bearer\"").unwrap(),
            AuthSchemeRequirement::OAuth21OrBearer
        );
        assert!(serde_yaml::from_str::<AuthSchemeRequirement>("\"amp_jtw\"").is_err());
        assert!(serde_yaml::from_str::<AuthSchemeRequirement>("\"oath21\"").is_err());

        assert_eq!(
            serde_yaml::from_str::<UpstreamAuthMode>("\"strip\"").unwrap(),
            UpstreamAuthMode::None
        );
        assert_eq!(
            serde_yaml::from_str::<UpstreamAuthMode>("\"none\"").unwrap(),
            UpstreamAuthMode::None
        );
        assert!(serde_yaml::from_str::<UpstreamAuthMode>("\"unknown_mode\"").is_err());

        assert_eq!(
            build_upstream_auth_header(
                UpstreamAuthMode::BearerInject,
                Some("X-Custom-Auth"),
                Some("tok123")
            ),
            Some(("X-Custom-Auth".to_string(), "Bearer tok123".to_string()))
        );
        assert_eq!(
            build_upstream_auth_header(UpstreamAuthMode::HeaderInject, None, Some("api123")),
            Some(("X-Api-Key".to_string(), "api123".to_string()))
        );
        assert_eq!(
            build_upstream_auth_header(UpstreamAuthMode::None, None, Some("tok")),
            None
        );
    }

    #[test]
    fn canonical_secret_resolve_path_prefix_and_data_path_work() {
        let dir = tempfile::tempdir().unwrap();
        let raw_path = dir.path().join("raw.key");
        let json_path = dir.path().join("cfg.json");
        let env_path = dir.path().join("svc.env");

        crate::crypto::write_file_0600(&raw_path, b"  raw-val-01 \n").unwrap();
        crate::crypto::write_file_0600(&json_path, br#"{"nested":{"api_key":"json-val-02"}}"#)
            .unwrap();
        crate::crypto::write_file_0600(&env_path, b"# cmt\nexport TOK='env-val-03'\n").unwrap();

        assert_eq!(
            SecretRef::new(format!("file:{}", raw_path.display()))
                .resolve(true)
                .unwrap(),
            "raw-val-01"
        );
        assert_eq!(
            SecretRef::new(format!("file:{}#json:nested.api_key", json_path.display()))
                .resolve(true)
                .unwrap(),
            "json-val-02"
        );
        assert_eq!(
            SecretRef::new(format!("file:{}#env:TOK", env_path.display()))
                .resolve(true)
                .unwrap(),
            "env-val-03"
        );

        let missing = dir.path().join("secret-missing-file.key");
        let err = SecretRef::new(format!("file:{}", missing.display()))
            .resolve(true)
            .unwrap_err();
        assert!(!err.to_string().contains("secret-missing-file.key"));

        assert!(path_matches_prefix("/mcp/nmem/ro", "/mcp/nmem/ro"));
        assert!(path_matches_prefix("/mcp/nmem/ro/sse", "/mcp/nmem/ro"));
        assert!(!path_matches_prefix("/mcp/nmem/ro2", "/mcp/nmem/ro"));
        assert!(path_matches_prefix("/anything", "/"));

        let data = Path::new("/var/lib/cardo");
        assert_eq!(
            resolve_data_path(data, "./data/oauth-state.json"),
            PathBuf::from("/var/lib/cardo/oauth-state.json")
        );
        assert_eq!(
            resolve_data_path(data, "data/audit.log"),
            PathBuf::from("/var/lib/cardo/audit.log")
        );
        assert_eq!(
            resolve_data_path(data, "/etc/cardo/custom.json"),
            PathBuf::from("/etc/cardo/custom.json")
        );
        assert_eq!(
            resolve_data_path(data, "oauth-state.json"),
            PathBuf::from("/var/lib/cardo/oauth-state.json")
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_from_file_rejects_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real_path = dir.path().join("cardo.yaml");
        let link_path = dir.path().join("cardo-link.yaml");
        let yaml = CardoConfig::default().to_yaml_string().unwrap();
        std::fs::write(&real_path, yaml).unwrap();
        std::os::unix::fs::symlink(&real_path, &link_path).unwrap();

        assert!(CardoConfig::load_from_file(&real_path).is_ok());
        assert!(CardoConfig::load_from_file(&link_path).is_err());
    }

    #[test]
    fn load_from_file_rejects_oversized_config() {
        let dir = tempfile::tempdir().unwrap();
        let big_path = dir.path().join("oversized.yaml");
        let oversized = vec![b' '; (MAX_CONFIG_FILE_BYTES as usize) + 64];
        std::fs::write(&big_path, oversized).unwrap();

        let err = CardoConfig::load_from_file(&big_path).unwrap_err();
        assert!(err.to_string().contains("exceeds maximum size"));
    }

    #[cfg(unix)]
    #[test]
    fn config_backup_list_and_consume_reject_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let backups_dir = data_dir.join("backups");
        std::fs::create_dir_all(&backups_dir).unwrap();

        let outside = dir.path().join("outside.yaml");
        let yaml = CardoConfig::default().to_yaml_string().unwrap();
        std::fs::write(&outside, yaml).unwrap();

        let symlink_backup = backups_dir.join("snapshot-0000000000000001-000001-abcdef123456.yaml");
        std::os::unix::fs::symlink(&outside, &symlink_backup).unwrap();

        let real_backup =
            write_config_backup(&data_dir, &CardoConfig::default(), "abcdef123456", 5).unwrap();

        let listed = list_config_backups(&data_dir);
        assert_eq!(listed, vec![real_backup.clone()]);
        assert!(!listed.contains(&symlink_backup));

        assert!(consume_config_backup(&symlink_backup).is_err());
        assert!(consume_config_backup(&real_backup).is_ok());
    }
}
