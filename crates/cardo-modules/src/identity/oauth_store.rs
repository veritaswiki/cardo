//! OAuth 2.1 `0600` persisted state store (`oauth-state.json`), client/token/code
//! records, expiration pruning, and refresh-token rotation tracking.

use super::AudienceClaim;
use anyhow::{Context, Result};
use cardo_core::config::{OAuth21Config, resolve_data_path};
use cardo_core::crypto::write_file_0600;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct AccessTokenRecord {
    pub(super) client_id: String,
    pub(super) subject: String,
    pub(super) scope: String,
    pub(super) resource: String,
    pub(super) family_id: String,
    pub(super) issued_at_ms: i64,
    pub(super) expires_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct RefreshTokenRecord {
    pub(super) client_id: String,
    pub(super) subject: String,
    pub(super) scope: String,
    pub(super) resource: String,
    pub(super) family_id: String,
    pub(super) issued_at_ms: i64,
    pub(super) expires_at_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct PersistedOAuthState {
    #[serde(default = "default_state_version")]
    pub(super) version: u32,
    #[serde(default)]
    pub(super) clients: BTreeMap<String, RegisteredClient>,
    #[serde(default)]
    pub(super) access_tokens: BTreeMap<String, AccessTokenRecord>,
    #[serde(default)]
    pub(super) refresh_tokens: BTreeMap<String, RefreshTokenRecord>,
    /// Tracks rotated refresh token hashes -> family_id so replay triggers
    /// immediate `invalid_grant` and revokes the entire token family.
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

#[derive(Debug, Clone)]
pub(super) struct OAuthStateStore {
    pub(super) file_path: PathBuf,
    pub(super) loaded_mtime: Option<SystemTime>,
    pub(super) state: PersistedOAuthState,
}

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
        let Ok(meta) = std::fs::metadata(&self.file_path) else {
            return;
        };
        let mtime = meta.modified().ok();
        if mtime.is_some() && mtime == self.loaded_mtime {
            return;
        }
        if let Ok(raw) = std::fs::read_to_string(&self.file_path)
            && let Ok(parsed) = serde_json::from_str::<PersistedOAuthState>(&raw)
        {
            self.state = parsed;
            self.loaded_mtime = mtime;
        }
    }

    pub(super) fn prune_expired(&mut self, now_ms: i64) {
        self.state
            .access_tokens
            .retain(|_, rec| rec.expires_at_ms > now_ms);
        self.state
            .refresh_tokens
            .retain(|_, rec| rec.expires_at_ms > now_ms);
        if self.state.rotated_refresh_hashes.len() > 2048 {
            let active_families: BTreeSet<String> = self
                .state
                .refresh_tokens
                .values()
                .map(|r| r.family_id.clone())
                .collect();
            self.state
                .rotated_refresh_hashes
                .retain(|_, fam| active_families.contains(fam));
        }
    }

    pub(super) fn save(&mut self, now_ms: i64) -> Result<()> {
        self.prune_expired(now_ms);
        let serialized =
            serde_json::to_vec_pretty(&self.state).context("failed serializing OAuth state")?;
        write_file_0600(&self.file_path, &serialized)?;
        self.loaded_mtime = std::fs::metadata(&self.file_path)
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
