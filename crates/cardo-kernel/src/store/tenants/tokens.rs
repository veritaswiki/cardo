use super::{
    ActiveOperatorTokenRow, MAX_ACTIVE_OPERATOR_TOKENS_PER_USER, MAX_ACTIVE_OPERATOR_TOKENS_TOTAL,
    MAX_LIST_OPERATOR_TOKENS_LIMIT, MAX_TOKEN_ALLOWED_ROUTES, MAX_TOKEN_ROUTE_BYTES,
    MAX_TOKEN_SCOPES, TenantStoreError,
};
use crate::store::{KernelStore, format_utc_ts, parse_utc_ts};
use crate::tenant::normalize_pat_scopes;
use anyhow::Result;
use cardo_core::crypto::{generate_prefixed_token, hash_token_sha256_hex};
use cardo_core::model::{ApiTokenCreated, ApiTokenView};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{TransactionBehavior, params};
use std::collections::BTreeSet;

fn map_api_token_view(r: &rusqlite::Row<'_>) -> rusqlite::Result<ApiTokenView> {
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
}

fn normalize_and_validate_allowed_routes(
    allowed_routes: Vec<String>,
) -> std::result::Result<Vec<String>, TenantStoreError> {
    if allowed_routes.len() > MAX_TOKEN_ALLOWED_ROUTES {
        return Err(TenantStoreError::InvalidInput(format!(
            "allowed_routes exceeds maximum of {MAX_TOKEN_ALLOWED_ROUTES} entries"
        )));
    }
    let mut clean = Vec::new();
    for raw in allowed_routes {
        if raw.chars().any(char::is_control) {
            return Err(TenantStoreError::InvalidInput(
                "allowed_routes entries must not contain control characters".to_string(),
            ));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_TOKEN_ROUTE_BYTES
            || !trimmed.starts_with('/')
            || trimmed.chars().any(char::is_whitespace)
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.split('/').any(|seg| seg == "..")
        {
            return Err(TenantStoreError::InvalidInput(
                "allowed_routes entries must be normalized relative paths starting with '/' without traversal or query fragments".to_string(),
            ));
        }
        let norm = cardo_core::config::normalize_route_path(trimmed);
        if !clean.iter().any(|existing| existing == &norm) {
            clean.push(norm);
        }
    }
    Ok(clean)
}

impl KernelStore {
    pub fn list_operator_tokens(&self, user_id: &str) -> Result<Vec<ApiTokenView>> {
        let conn = self.lock_read_conn();
        let limit = i64::try_from(MAX_LIST_OPERATOR_TOKENS_LIMIT).unwrap_or(512);
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, prefix, scopes_json, allowed_routes_json,
                    last_used_at, expires_at, created_at
             FROM operator_tokens
             WHERE user_id = ?1 AND revoked_at IS NULL
             ORDER BY created_at DESC
             LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![user_id, limit], map_api_token_view)?
            .filter_map(std::result::Result::ok)
            .collect();
        Ok(rows)
    }

    pub fn list_all_operator_tokens(&self) -> Result<Vec<ApiTokenView>> {
        let conn = self.lock_read_conn();
        let limit = i64::try_from(MAX_LIST_OPERATOR_TOKENS_LIMIT).unwrap_or(512);
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, prefix, scopes_json, allowed_routes_json,
                    last_used_at, expires_at, created_at
             FROM operator_tokens
             WHERE revoked_at IS NULL
             ORDER BY created_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit], map_api_token_view)?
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
        if scopes.len() > MAX_TOKEN_SCOPES {
            return Err(TenantStoreError::InvalidInput(format!(
                "scopes exceeds maximum of {MAX_TOKEN_SCOPES} entries"
            )));
        }

        let clean_scopes = normalize_pat_scopes(scopes).map_err(TenantStoreError::InvalidInput)?;
        let clean_routes = normalize_and_validate_allowed_routes(allowed_routes)?;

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

        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE operator_tokens SET revoked_at = ?1
             WHERE revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ?1",
            params![now_str],
        )?;
        let user_active: i64 = tx.query_row(
            "SELECT COUNT(*) FROM operator_tokens WHERE user_id = ?1 AND revoked_at IS NULL",
            params![user_id],
            |r| r.get(0),
        )?;
        if usize::try_from(user_active.max(0)).unwrap_or(usize::MAX)
            >= MAX_ACTIVE_OPERATOR_TOKENS_PER_USER
        {
            return Err(TenantStoreError::Conflict(
                "active operator token quota exceeded for user".to_string(),
            ));
        }
        let total_active: i64 = tx.query_row(
            "SELECT COUNT(*) FROM operator_tokens WHERE revoked_at IS NULL",
            [],
            |r| r.get(0),
        )?;
        if usize::try_from(total_active.max(0)).unwrap_or(usize::MAX)
            >= MAX_ACTIVE_OPERATOR_TOKENS_TOTAL
        {
            return Err(TenantStoreError::Conflict(
                "active operator token quota exceeded".to_string(),
            ));
        }

        tx.execute(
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
        tx.commit()?;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::RegisterUserParams;
    use cardo_core::config::RegistrationMode;

    fn test_store_with_user() -> (tempfile::TempDir, KernelStore, String) {
        let dir = tempfile::tempdir().unwrap();
        let store = KernelStore::open(dir.path(), None, 7).unwrap();
        let (user, _) = store
            .register_operator_user(RegisterUserParams {
                username: "alice",
                email: Some("alice@example.com"),
                display_name: "Alice",
                password_hash: "argon2id-test-hash",
                registration_mode: RegistrationMode::Open,
                session_token_hash: "sess_hash_init",
                user_agent: None,
                session_ttl_hours: 24,
            })
            .unwrap();
        (dir, store, user.id)
    }

    #[test]
    fn store_validates_allowed_routes_and_enforces_token_quota_after_pruning_expired() {
        let (_dir, store, uid) = test_store_with_user();

        for bad_route in [
            "v1/models",
            "/v1/../admin",
            "/v1/models?foo=1",
            "/v1/models#frag",
            "/v1/models bad",
            "/v1/models\r\n",
        ] {
            let err = store
                .create_operator_token(
                    &uid,
                    "bad-route",
                    vec!["models:invoke".to_string()],
                    vec![bad_route.to_string()],
                    None,
                )
                .unwrap_err();
            assert!(matches!(err, TenantStoreError::InvalidInput(_)));
        }

        let too_many_routes = vec!["/v1/models".to_string(); MAX_TOKEN_ALLOWED_ROUTES + 1];
        assert!(matches!(
            store
                .create_operator_token(
                    &uid,
                    "too-many",
                    vec!["models:invoke".to_string()],
                    too_many_routes,
                    None,
                )
                .unwrap_err(),
            TenantStoreError::InvalidInput(_)
        ));

        for idx in 0..MAX_ACTIVE_OPERATOR_TOKENS_PER_USER {
            store
                .create_operator_token(
                    &uid,
                    &format!("tok-{idx}"),
                    vec!["admin:read".to_string()],
                    vec!["/api/hub/".to_string()],
                    Some(1),
                )
                .unwrap();
        }
        assert_eq!(
            store.list_operator_tokens(&uid).unwrap().len(),
            MAX_ACTIVE_OPERATOR_TOKENS_PER_USER
        );
        assert_eq!(
            store.list_all_operator_tokens().unwrap().len(),
            MAX_ACTIVE_OPERATOR_TOKENS_PER_USER
        );

        let quota_err = store
            .create_operator_token(
                &uid,
                "overflow",
                vec!["admin:read".to_string()],
                Vec::new(),
                None,
            )
            .unwrap_err();
        assert!(matches!(quota_err, TenantStoreError::Conflict(_)));

        let expired_ts = format_utc_ts(Utc::now() - Duration::minutes(5));
        {
            let conn = store.lock_conn();
            conn.execute(
                "UPDATE operator_tokens SET expires_at = ?1 WHERE name = 'tok-0'",
                params![expired_ts],
            )
            .unwrap();
        }

        let minted = store
            .create_operator_token(
                &uid,
                "after-prune",
                vec!["admin:read".to_string()],
                vec!["/api/hub/".to_string()],
                None,
            )
            .unwrap();
        assert_eq!(minted.token.allowed_routes, vec!["/api/hub".to_string()]);
    }
}
