//! Lightweight single-operator scoped PAT (`operator_tokens`) CRUD and lock-free loader.
//! Stores ONLY SHA-256 token digests + display prefix + scopes + route allowlist (zero plaintext).

use super::{ActiveOperatorTokenRow, TenantStoreError};
use crate::store::{KernelStore, format_utc_ts, parse_utc_ts};
use anyhow::Result;
use cardo_core::crypto::{generate_prefixed_token, hash_token_sha256_hex};
use cardo_core::model::{ApiTokenCreated, ApiTokenView};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{TransactionBehavior, params};
use std::collections::BTreeSet;

impl KernelStore {
    pub fn list_operator_tokens(&self, user_id: &str) -> Result<Vec<ApiTokenView>> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, prefix, scopes_json, allowed_routes_json,
                    last_used_at, expires_at, created_at
             FROM operator_tokens
             WHERE user_id = ?1 AND revoked_at IS NULL
             ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map(params![user_id], |r| {
                let scopes_raw: String = r.get(3)?;
                let routes_raw: String = r.get(4)?;
                let last_raw: Option<String> = r.get(5)?;
                let exp_raw: Option<String> = r.get(6)?;
                let created_raw: String = r.get(7)?;
                Ok(ApiTokenView {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    prefix: r.get(2)?,
                    scopes: serde_json::from_str(&scopes_raw).unwrap_or_default(),
                    allowed_routes: serde_json::from_str(&routes_raw).unwrap_or_default(),
                    last_used_at: last_raw.as_deref().map(parse_utc_ts),
                    expires_at: exp_raw.as_deref().map(parse_utc_ts),
                    created_at: parse_utc_ts(&created_raw),
                })
            })?
            .filter_map(std::result::Result::ok)
            .collect();
        Ok(rows)
    }

    pub fn list_all_operator_tokens(&self) -> Result<Vec<ApiTokenView>> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, prefix, scopes_json, allowed_routes_json,
                    last_used_at, expires_at, created_at
             FROM operator_tokens
             WHERE revoked_at IS NULL
             ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let scopes_raw: String = r.get(3)?;
                let routes_raw: String = r.get(4)?;
                let last_raw: Option<String> = r.get(5)?;
                let exp_raw: Option<String> = r.get(6)?;
                let created_raw: String = r.get(7)?;
                Ok(ApiTokenView {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    prefix: r.get(2)?,
                    scopes: serde_json::from_str(&scopes_raw).unwrap_or_default(),
                    allowed_routes: serde_json::from_str(&routes_raw).unwrap_or_default(),
                    last_used_at: last_raw.as_deref().map(parse_utc_ts),
                    expires_at: exp_raw.as_deref().map(parse_utc_ts),
                    created_at: parse_utc_ts(&created_raw),
                })
            })?
            .filter_map(std::result::Result::ok)
            .collect();
        Ok(rows)
    }

    pub fn create_operator_token(
        &self,
        user_id: &str,
        name: &str,
        scopes: Vec<String>,
        allowed_routes: Vec<String>,
        expires_in_days: Option<u32>,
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
            .filter(|s| !s.is_empty())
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
            .collect();

        let now = Utc::now();
        let now_str = format_utc_ts(now);
        let expires_at =
            expires_in_days.map(|days| now + Duration::days(i64::from(days.clamp(1, 3650))));
        let expires_str = expires_at.map(format_utc_ts);

        let token_id = format!("tok_{}", uuid::Uuid::new_v4().simple());
        let raw_secret = generate_prefixed_token("cardo_pat");
        let token_hash = hash_token_sha256_hex(&raw_secret);
        let prefix = format!("{}...", crate::http_util::safe_utf8_prefix(&raw_secret, 16));

        let scopes_json = serde_json::to_string(&clean_scopes)
            .map_err(|e| TenantStoreError::Internal(anyhow::Error::from(e)))?;
        let routes_json = serde_json::to_string(&clean_routes)
            .map_err(|e| TenantStoreError::Internal(anyhow::Error::from(e)))?;

        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO operator_tokens
             (id, user_id, name, token_hash, prefix, scopes_json, allowed_routes_json, expires_at, last_used_at, revoked_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL, ?9)",
            params![
                token_id,
                user_id,
                clean_name,
                token_hash,
                prefix,
                scopes_json,
                routes_json,
                expires_str,
                now_str,
            ],
        )?;

        Ok(ApiTokenCreated {
            token: ApiTokenView {
                id: token_id,
                name: clean_name.to_string(),
                prefix,
                scopes: clean_scopes,
                allowed_routes: clean_routes,
                last_used_at: None,
                expires_at,
                created_at: now,
            },
            secret: raw_secret,
        })
    }

    pub fn revoke_operator_token(&self, token_id: &str, user_id: Option<&str>) -> Result<bool> {
        let conn = self.lock_conn();
        let now_str = format_utc_ts(Utc::now());
        let updated = match user_id {
            Some(uid) => conn.execute(
                "UPDATE operator_tokens SET revoked_at = ?3
                 WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NULL",
                params![token_id, uid, now_str],
            )?,
            None => conn.execute(
                "UPDATE operator_tokens SET revoked_at = ?2
                 WHERE id = ?1 AND revoked_at IS NULL",
                params![token_id, now_str],
            )?,
        };
        Ok(updated > 0)
    }

    pub fn load_active_operator_tokens(&self) -> Result<Vec<ActiveOperatorTokenRow>> {
        let conn = self.lock_read_conn();
        let now = Utc::now();
        let mut stmt = conn.prepare_cached(
            "SELECT t.id, t.user_id, t.name, t.token_hash,
                    t.scopes_json, t.allowed_routes_json, t.expires_at
             FROM operator_tokens t
             INNER JOIN users u ON u.id = t.user_id
             WHERE t.revoked_at IS NULL AND u.disabled = 0",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let scopes_raw: String = r.get(4)?;
                let routes_raw: String = r.get(5)?;
                let exp_raw: Option<String> = r.get(6)?;
                Ok(ActiveOperatorTokenRow {
                    id: r.get(0)?,
                    user_id: r.get(1)?,
                    name: r.get(2)?,
                    token_hash: r.get(3)?,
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

    pub fn touch_operator_tokens_last_used(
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
            let mut stmt =
                tx.prepare_cached("UPDATE operator_tokens SET last_used_at = ?2 WHERE id = ?1")?;
            let unique: BTreeSet<&str> = token_ids.iter().map(String::as_str).collect();
            for tid in unique {
                let _ = stmt.execute(params![tid, ts]);
            }
        }
        tx.commit()?;
        Ok(())
    }
}
