use super::AudienceClaim;
use anyhow::{Context, Result};
use cardo_core::config::{OAuth21Config, resolve_data_path};
use cardo_core::crypto::write_file_0600;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct RegisteredClient {
    pub(super) client_id: String,
    pub(super) client_name: String,
    pub(super) redirect_uris: Vec<String>,
    pub(super) grant_types: Vec<String>,
    pub(super) response_types: Vec<String>,
    pub(super) token_endpoint_auth_method: String,
    pub(super) scope: String,
    pub(super) client_id_issued_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) client_secret_hash: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct AccessTokenRecord {
    pub(super) client_id: String,
    pub(super) subject: String,
    pub(super) scope: String,
    pub(super) resource: String,
    pub(super) family_id: String,
    pub(super) issued_at_ms: i64,
    pub(super) expires_at_ms: i64,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct RefreshTokenRecord {
    pub(super) client_id: String,
    pub(super) subject: String,
    pub(super) scope: String,
    pub(super) resource: String,
    pub(super) family_id: String,
    pub(super) issued_at_ms: i64,
    pub(super) expires_at_ms: i64,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct PersistedOAuthState {
    #[serde(default = "default_state_version")]
    pub(super) version: u32,
    #[serde(default)]
    pub(super) clients: BTreeMap<String, RegisteredClient>,
    #[serde(default)]
    pub(super) access_tokens: BTreeMap<String, AccessTokenRecord>,
    #[serde(default)]
    pub(super) refresh_tokens: BTreeMap<String, RefreshTokenRecord>,
    #[serde(default)]
    pub(super) rotated_refresh_hashes: BTreeMap<String, String>,
}

pub(super) fn default_state_version() -> u32 {
    1
}

#[derive(Debug, Clone)]
pub(super) struct AuthCodeRecord {
    pub(super) client_id: String,
    pub(super) redirect_uri: String,
    pub(super) code_challenge: String,
    pub(super) scope: String,
    pub(super) resource: String,
    pub(super) expires_at_ms: i64,
}

#[derive(Debug, Clone)]
pub(super) struct ResolvedClient {
    pub(super) kind: ClientKind,
    pub(super) client_id: String,
    pub(super) client_name: String,
    pub(super) redirect_uris: Vec<String>,
    pub(super) token_endpoint_auth_method: String,
    pub(super) client_secret_hash: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ClientKind {
    Static,
    Dcr,
}

#[derive(Clone)]
pub(super) struct OAuthStateStore {
    pub(super) file_path: PathBuf,
    pub(super) loaded_mtime: Option<SystemTime>,
    pub(super) state: PersistedOAuthState,
}

pub(super) const MAX_OAUTH_STATE_BYTES: u64 = 16 * 1024 * 1024;
pub(super) const MAX_REGISTERED_CLIENTS: usize = 1024;
pub(super) const MAX_ACCESS_TOKENS: usize = 4096;
pub(super) const MAX_REFRESH_TOKENS: usize = 4096;
pub(super) const MAX_ROTATED_REFRESH_HASHES: usize = 4096;

impl OAuthStateStore {
    pub(super) fn new(file_path: PathBuf) -> Self {
        let mut store = Self {
            file_path,
            loaded_mtime: None,
            state: PersistedOAuthState {
                version: 1,
                ..Default::default()
            },
        };
        store.reload_if_changed();
        store
    }

    pub(super) fn reload_if_changed(&mut self) {
        let Ok(meta) = std::fs::symlink_metadata(&self.file_path) else {
            return;
        };
        if !meta.file_type().is_file() || meta.len() > MAX_OAUTH_STATE_BYTES {
            return;
        }
        let mtime = meta.modified().ok();
        if mtime.is_some() && mtime == self.loaded_mtime {
            return;
        }
        let Ok(file) = std::fs::File::open(&self.file_path) else {
            return;
        };
        let Ok(file_meta) = file.metadata() else {
            return;
        };
        if !file_meta.file_type().is_file() || file_meta.len() > MAX_OAUTH_STATE_BYTES {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if file_meta.ino() != meta.ino() || file_meta.dev() != meta.dev() {
                return;
            }
        }
        let mut buf = Vec::new();
        if file
            .take(MAX_OAUTH_STATE_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .is_err()
        {
            return;
        }
        if (buf.len() as u64) > MAX_OAUTH_STATE_BYTES {
            return;
        }
        let Ok(parsed) = serde_json::from_slice::<PersistedOAuthState>(&buf) else {
            return;
        };
        self.state = parsed;
        self.loaded_mtime = file_meta.modified().ok().or(mtime);
        self.prune_expired(chrono::Utc::now().timestamp_millis());
    }

    pub(super) fn prune_expired(&mut self, now_ms: i64) -> bool {
        let before = (
            self.state.clients.len(),
            self.state.access_tokens.len(),
            self.state.refresh_tokens.len(),
            self.state.rotated_refresh_hashes.len(),
        );

        self.state
            .access_tokens
            .retain(|_, rec| rec.expires_at_ms > now_ms);
        self.state
            .refresh_tokens
            .retain(|_, rec| rec.expires_at_ms > now_ms);

        if !self.state.rotated_refresh_hashes.is_empty() {
            let active_families: BTreeSet<&str> = self
                .state
                .refresh_tokens
                .values()
                .map(|r| r.family_id.as_str())
                .chain(
                    self.state
                        .access_tokens
                        .values()
                        .map(|a| a.family_id.as_str()),
                )
                .collect();
            self.state
                .rotated_refresh_hashes
                .retain(|_, fam| active_families.contains(fam.as_str()));
        }

        while self.state.clients.len() > MAX_REGISTERED_CLIENTS {
            let Some(oldest) = self
                .state
                .clients
                .iter()
                .min_by_key(|(_, rec)| rec.client_id_issued_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.state.clients.remove(&oldest);
        }

        while self.state.access_tokens.len() > MAX_ACCESS_TOKENS {
            let Some(oldest) = self
                .state
                .access_tokens
                .iter()
                .min_by_key(|(_, rec)| rec.expires_at_ms)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.state.access_tokens.remove(&oldest);
        }

        while self.state.refresh_tokens.len() > MAX_REFRESH_TOKENS {
            let Some(oldest) = self
                .state
                .refresh_tokens
                .iter()
                .min_by_key(|(_, rec)| rec.expires_at_ms)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.state.refresh_tokens.remove(&oldest);
        }

        while self.state.rotated_refresh_hashes.len() > MAX_ROTATED_REFRESH_HASHES {
            let Some(first_key) = self.state.rotated_refresh_hashes.keys().next().cloned() else {
                break;
            };
            self.state.rotated_refresh_hashes.remove(&first_key);
        }

        let after = (
            self.state.clients.len(),
            self.state.access_tokens.len(),
            self.state.refresh_tokens.len(),
            self.state.rotated_refresh_hashes.len(),
        );
        before != after
    }

    pub(super) fn save(&mut self, now_ms: i64) -> Result<()> {
        self.prune_expired(now_ms);
        let serialized =
            serde_json::to_vec_pretty(&self.state).context("failed serializing OAuth state")?;
        write_file_0600(&self.file_path, &serialized)?;
        self.loaded_mtime = std::fs::symlink_metadata(&self.file_path)
            .ok()
            .and_then(|m| m.modified().ok());
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct OAuthJwtClaims {
    pub(super) iss: String,
    pub(super) sub: String,
    pub(super) aud: AudienceClaim,
    #[allow(dead_code)]
    pub(super) exp: u64,
    #[allow(dead_code)]
    pub(super) iat: u64,
    #[serde(default)]
    pub(super) client_id: Option<String>,
    #[serde(default)]
    pub(super) scope: Option<String>,
    #[serde(default)]
    pub(super) token_use: Option<String>,
}

pub(super) fn resolve_oauth_state_path(oauth: Option<&OAuth21Config>, data_dir: &Path) -> PathBuf {
    match oauth {
        Some(cfg) => resolve_data_path(data_dir, &cfg.state_file.to_string_lossy()),
        None => data_dir.join("oauth-state.json"),
    }
}

impl std::fmt::Debug for RegisteredClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisteredClient")
            .field("client_id", &self.client_id)
            .field("client_name", &self.client_name)
            .field("scope", &self.scope)
            .field(
                "client_secret_hash",
                &self.client_secret_hash.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for AccessTokenRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessTokenRecord")
            .field("client_id", &self.client_id)
            .field("subject", &self.subject)
            .field("scope", &self.scope)
            .field("resource", &self.resource)
            .field("family_id", &"[REDACTED]")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for RefreshTokenRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshTokenRecord")
            .field("client_id", &self.client_id)
            .field("subject", &self.subject)
            .field("scope", &self.scope)
            .field("resource", &self.resource)
            .field("family_id", &"[REDACTED]")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for PersistedOAuthState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistedOAuthState")
            .field("version", &self.version)
            .field("clients_count", &self.clients.len())
            .field("access_tokens_count", &self.access_tokens.len())
            .field("refresh_tokens_count", &self.refresh_tokens.len())
            .field(
                "rotated_refresh_hashes_count",
                &self.rotated_refresh_hashes.len(),
            )
            .finish()
    }
}

impl std::fmt::Debug for OAuthStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthStateStore")
            .field("file_path", &self.file_path)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    fn sample_client(client_id: &str, issued_at: i64) -> RegisteredClient {
        RegisteredClient {
            client_id: client_id.to_string(),
            client_name: "Test".to_string(),
            redirect_uris: vec![],
            grant_types: vec![],
            response_types: vec![],
            token_endpoint_auth_method: "none".to_string(),
            scope: "mcp:tools".to_string(),
            client_id_issued_at: issued_at,
            client_secret_hash: Some("secret-hash-value".to_string()),
        }
    }

    #[test]
    fn oauth_store_debug_redacts_secret_and_token_fields() {
        let client = sample_client("cid-1", 1);
        let dbg_client = format!("{client:?}");
        assert!(!dbg_client.contains("secret-hash-value"));
        assert!(dbg_client.contains("[REDACTED]"));

        let mut access_tokens = BTreeMap::new();
        access_tokens.insert(
            "raw-access-token-secret".to_string(),
            AccessTokenRecord {
                client_id: "cid-1".to_string(),
                subject: "sub-1".to_string(),
                scope: "mcp:tools".to_string(),
                resource: "https://mem.cardo.example".to_string(),
                family_id: "fam-secret-1".to_string(),
                issued_at_ms: 1,
                expires_at_ms: 2,
            },
        );
        let state = PersistedOAuthState {
            version: 1,
            clients: BTreeMap::new(),
            access_tokens,
            refresh_tokens: BTreeMap::new(),
            rotated_refresh_hashes: BTreeMap::new(),
        };
        let dbg_state = format!("{state:?}");
        assert!(!dbg_state.contains("raw-access-token-secret"));
        assert!(!dbg_state.contains("fam-secret-1"));
    }

    #[cfg(unix)]
    #[test]
    fn reload_if_changed_rejects_symlink_fail_closed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let target_path = dir.path().join("target-state.json");
        let mut target_state = PersistedOAuthState {
            version: 1,
            ..Default::default()
        };
        target_state.clients.insert(
            "symlink-client".to_string(),
            sample_client("symlink-client", 100),
        );
        std::fs::write(&target_path, serde_json::to_vec(&target_state)?)?;

        let link_path = dir.path().join("oauth-state.json");
        std::os::unix::fs::symlink(&target_path, &link_path)?;

        let mut store = OAuthStateStore::new(link_path);
        assert!(store.state.clients.is_empty());
        assert!(store.loaded_mtime.is_none());

        store.state.clients.insert(
            "existing-client".to_string(),
            sample_client("existing-client", 200),
        );
        store.reload_if_changed();
        assert!(store.state.clients.contains_key("existing-client"));
        assert!(!store.state.clients.contains_key("symlink-client"));
        assert!(store.loaded_mtime.is_none());
        Ok(())
    }

    #[test]
    fn reload_if_changed_rejects_oversized_state_file_fail_closed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let state_path = dir.path().join("oauth-state.json");
        let file = std::fs::File::create(&state_path)?;
        file.set_len(MAX_OAUTH_STATE_BYTES + 1)?;

        let mut store = OAuthStateStore::new(state_path);
        assert!(store.state.clients.is_empty());
        assert!(store.loaded_mtime.is_none());

        store.state.clients.insert(
            "existing-client".to_string(),
            sample_client("existing-client", 300),
        );
        store.reload_if_changed();
        assert!(store.state.clients.contains_key("existing-client"));
        assert!(store.loaded_mtime.is_none());
        Ok(())
    }

    #[test]
    fn prune_expired_caps_registered_clients_and_evicts_oldest() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = OAuthStateStore::new(dir.path().join("oauth-state.json"));
        let total = MAX_REGISTERED_CLIENTS + 5;
        for i in 0..total {
            let cid = format!("client-{i:04}");
            store
                .state
                .clients
                .insert(cid.clone(), sample_client(&cid, 1_000 + i as i64));
        }

        let changed = store.prune_expired(2_000_000);
        assert!(changed);
        assert_eq!(store.state.clients.len(), MAX_REGISTERED_CLIENTS);
        for i in 0..5 {
            assert!(!store.state.clients.contains_key(&format!("client-{i:04}")));
        }
        assert!(store.state.clients.contains_key("client-0005"));
        assert!(
            store
                .state
                .clients
                .contains_key(&format!("client-{:04}", total - 1))
        );
        Ok(())
    }
}
