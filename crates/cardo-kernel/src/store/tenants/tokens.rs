//! Scoped workspace API tokens, per-workspace resources, and bulk runtime loaders.

use super::{ActiveApiTokenRow, TenantStoreError, WorkspaceRow, map_workspace_row};
use crate::store::{KernelStore, format_utc_ts, parse_utc_ts};
use anyhow::{Context, Result};
use cardo_core::crypto::{generate_prefixed_token, hash_token_sha256_hex};
use cardo_core::model::{ApiTokenCreated, ApiTokenView, WorkspaceResourcesDoc, WorkspaceRole};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use std::collections::BTreeSet;

impl KernelStore {
    pub fn list_workspace_tokens(&self, workspace_id: &str) -> Result<Vec<ApiTokenView>> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, workspace_id, name, prefix, scopes_json, allowed_routes_json,
                    last_used_at, expires_at, created_at
             FROM workspace_api_tokens
             WHERE workspace_id = ?1 AND revoked_at IS NULL
             ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map(params![workspace_id], |r| {
                let scopes_raw: String = r.get(4)?;
                let routes_raw: String = r.get(5)?;
                let last_used_raw: Option<String> = r.get(6)?;
                let expires_raw: Option<String> = r.get(7)?;
                let created_raw: String = r.get(8)?;
                Ok(ApiTokenView {
                    id: r.get(0)?,
                    workspace_id: r.get(1)?,
                    name: r.get(2)?,
                    prefix: r.get(3)?,
                    scopes: serde_json::from_str(&scopes_raw).unwrap_or_default(),
                    allowed_routes: serde_json::from_str(&routes_raw).unwrap_or_default(),
                    last_used_at: last_used_raw.as_deref().map(parse_utc_ts),
                    expires_at: expires_raw.as_deref().map(parse_utc_ts),
                    created_at: parse_utc_ts(&created_raw),
                })
            })?
            .filter_map(std::result::Result::ok)
            .collect();
        Ok(rows)
    }

    pub fn create_workspace_token(
        &self,
        workspace_id: &str,
        user_id: &str,
        name: &str,
        scopes: Vec<String>,
        allowed_routes: Vec<String>,
        expires_in_days: Option<u64>,
    ) -> std::result::Result<ApiTokenCreated, TenantStoreError> {
        let clean_name = name.trim();
        if clean_name.is_empty() || clean_name.len() > 80 {
            return Err(TenantStoreError::InvalidInput(
                "token name must be 1..=80 characters".to_string(),
            ));
        }
        let clean_scopes: Vec<String> = scopes
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s.len() <= 64)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if clean_scopes.is_empty() {
            return Err(TenantStoreError::InvalidInput(
                "at least one token scope is required".to_string(),
            ));
        }
        let clean_routes: Vec<String> = allowed_routes
            .into_iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .map(|r| cardo_core::config::normalize_route_path(&r))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let now = Utc::now();
        let expires_at = expires_in_days
            .filter(|&d| d > 0)
            .map(|d| now + Duration::days(d.min(3650) as i64));

        let token_id = format!("tok_{}", uuid::Uuid::new_v4().simple());
        let secret = generate_prefixed_token("cardo_pat");
        let token_hash = hash_token_sha256_hex(&secret);
        let prefix = format!("{}...", crate::http_util::safe_utf8_prefix(&secret, 14));
        let scopes_json = serde_json::to_string(&clean_scopes).unwrap_or_else(|_| "[]".to_string());
        let routes_json = serde_json::to_string(&clean_routes).unwrap_or_else(|_| "[]".to_string());

        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO workspace_api_tokens
             (id, workspace_id, user_id, name, token_hash, prefix, scopes_json, allowed_routes_json, expires_at, last_used_at, revoked_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, ?10)",
            params![
                token_id,
                workspace_id,
                user_id,
                clean_name,
                token_hash,
                prefix,
                scopes_json,
                routes_json,
                expires_at.map(format_utc_ts),
                format_utc_ts(now),
            ],
        )?;

        Ok(ApiTokenCreated {
            token: ApiTokenView {
                id: token_id,
                workspace_id: workspace_id.to_string(),
                name: clean_name.to_string(),
                prefix,
                scopes: clean_scopes,
                allowed_routes: clean_routes,
                last_used_at: None,
                expires_at,
                created_at: now,
            },
            secret,
        })
    }

    pub fn revoke_workspace_token(
        &self,
        workspace_id: &str,
        token_id: &str,
        actor_user_id: &str,
        actor_role: WorkspaceRole,
    ) -> std::result::Result<(), TenantStoreError> {
        if !actor_role.can_manage_tokens() {
            return Err(TenantStoreError::Forbidden(
                "viewer role cannot revoke API tokens".to_string(),
            ));
        }

        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owner_uid: Option<String> = tx
            .query_row(
                "SELECT user_id FROM workspace_api_tokens
                 WHERE id = ?1 AND workspace_id = ?2 AND revoked_at IS NULL",
                params![token_id, workspace_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(token_owner) = owner_uid else {
            return Err(TenantStoreError::NotFound(
                "API token not found".to_string(),
            ));
        };
        if !actor_role.can_manage_workspace() && token_owner != actor_user_id {
            return Err(TenantStoreError::Forbidden(
                "members can only revoke their own API tokens".to_string(),
            ));
        }

        tx.execute(
            "UPDATE workspace_api_tokens SET revoked_at = ?3 WHERE id = ?1 AND workspace_id = ?2",
            params![token_id, workspace_id, format_utc_ts(Utc::now())],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_workspace_resources(
        &self,
        workspace_id: &str,
    ) -> std::result::Result<WorkspaceResourcesDoc, TenantStoreError> {
        let conn = self.lock_read_conn();
        let raw: Option<String> = conn
            .query_row(
                "SELECT resources_json FROM workspaces WHERE id = ?1",
                params![workspace_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(json_str) = raw else {
            return Err(TenantStoreError::NotFound(
                "workspace not found".to_string(),
            ));
        };
        let doc: WorkspaceResourcesDoc = if json_str.trim().is_empty() || json_str.trim() == "{}" {
            WorkspaceResourcesDoc::default()
        } else {
            serde_json::from_str(&json_str).unwrap_or_default()
        };
        Ok(doc)
    }

    pub fn put_workspace_resources(
        &self,
        workspace_id: &str,
        doc: &WorkspaceResourcesDoc,
    ) -> std::result::Result<WorkspaceResourcesDoc, TenantStoreError> {
        let serialized = serde_json::to_string(doc)
            .context("failed serializing workspace resources document")?;
        let conn = self.lock_conn();
        let updated = conn.execute(
            "UPDATE workspaces SET resources_json = ?2, updated_at = ?3 WHERE id = ?1",
            params![workspace_id, serialized, format_utc_ts(Utc::now())],
        )?;
        if updated == 0 {
            return Err(TenantStoreError::NotFound(
                "workspace not found".to_string(),
            ));
        }
        Ok(doc.clone())
    }

    pub fn load_all_workspaces(&self) -> Result<Vec<WorkspaceRow>> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, slug, name, is_personal, owner_user_id, resources_json, created_at, updated_at
             FROM workspaces
             ORDER BY created_at ASC",
        )?;
        let rows = stmt
            .query_map([], map_workspace_row)?
            .filter_map(std::result::Result::ok)
            .collect();
        Ok(rows)
    }

    pub fn load_active_api_tokens(&self) -> Result<Vec<ActiveApiTokenRow>> {
        let conn = self.lock_read_conn();
        let now = Utc::now();
        let mut stmt = conn.prepare_cached(
            "SELECT t.id, t.workspace_id, w.slug, t.user_id, t.name, t.token_hash,
                    t.scopes_json, t.allowed_routes_json, t.expires_at
             FROM workspace_api_tokens t
             INNER JOIN workspaces w ON w.id = t.workspace_id
             INNER JOIN users u ON u.id = t.user_id
             WHERE t.revoked_at IS NULL AND u.disabled = 0",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let scopes_raw: String = r.get(6)?;
                let routes_raw: String = r.get(7)?;
                let exp_raw: Option<String> = r.get(8)?;
                Ok(ActiveApiTokenRow {
                    id: r.get(0)?,
                    workspace_id: r.get(1)?,
                    workspace_slug: r.get(2)?,
                    user_id: r.get(3)?,
                    name: r.get(4)?,
                    token_hash: r.get(5)?,
                    scopes: serde_json::from_str(&scopes_raw).unwrap_or_default(),
                    allowed_routes: serde_json::from_str(&routes_raw).unwrap_or_default(),
                    expires_at: exp_raw.as_deref().map(parse_utc_ts),
                })
            })?
            .filter_map(std::result::Result::ok)
            .filter(|t| t.expires_at.is_none_or(|exp| exp > now))
            .collect();
        Ok(rows)
    }

    pub fn touch_api_tokens_last_used(
        &self,
        token_ids: &[String],
        now: DateTime<Utc>,
    ) -> Result<()> {
        if token_ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ts = format_utc_ts(now);
        {
            let mut stmt = tx.prepare_cached(
                "UPDATE workspace_api_tokens SET last_used_at = ?2 WHERE id = ?1",
            )?;
            let unique: BTreeSet<&str> = token_ids.iter().map(String::as_str).collect();
            for tid in unique {
                let _ = stmt.execute(params![tid, ts]);
            }
        }
        tx.commit()?;
        Ok(())
    }
}
