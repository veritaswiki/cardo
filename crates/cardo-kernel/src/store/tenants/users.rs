use super::{
    MAX_ACTIVE_OAUTH_STATES, OAuthLoginStateRow, OAuthUpsertParams, RegisterUserParams,
    SessionAuthRecord, TenantStoreError, UserRow, allocate_unique_username, insert_session_in_tx,
    map_user_row, username_exists,
};
use crate::store::{KernelStore, format_utc_ts, parse_utc_ts};
use anyhow::{Result, bail};
use cardo_core::config::RegistrationMode;
use cardo_core::model::UserSessionView;
use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

impl KernelStore {
    pub fn count_users(&self) -> Result<usize> {
        let conn = self.lock_read_conn();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        Ok(usize::try_from(n.max(0)).unwrap_or(0))
    }

    pub fn find_user_by_identifier(&self, identifier: &str) -> Result<Option<UserRow>> {
        let ident = identifier.trim();
        if ident.is_empty() {
            return Ok(None);
        }
        let conn = self.lock_read_conn();
        let row = conn
            .query_row(
                "SELECT id, username, email, display_name, avatar_url, password_hash,
                        is_superadmin, disabled, created_at, updated_at
                 FROM users
                 WHERE LOWER(username) = LOWER(?1)
                    OR (email IS NOT NULL AND LOWER(email) = LOWER(?1))
                 LIMIT 1",
                params![ident],
                map_user_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn get_user_by_id(&self, user_id: &str) -> Result<Option<UserRow>> {
        let conn = self.lock_read_conn();
        let row = conn
            .query_row(
                "SELECT id, username, email, display_name, avatar_url, password_hash,
                        is_superadmin, disabled, created_at, updated_at
                 FROM users WHERE id = ?1 LIMIT 1",
                params![user_id],
                map_user_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_user_providers(&self, user_id: &str, has_password: bool) -> Result<Vec<String>> {
        let mut providers = Vec::new();
        if has_password {
            providers.push("password".to_string());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT DISTINCT provider FROM oauth_identities WHERE user_id = ?1 ORDER BY provider ASC",
        )?;
        let rows = stmt.query_map(params![user_id], |r| r.get::<_, String>(0))?;
        for r in rows.flatten() {
            if !providers.contains(&r) {
                providers.push(r);
            }
        }
        Ok(providers)
    }

    pub fn register_operator_user(
        &self,
        params_in: RegisterUserParams<'_>,
    ) -> std::result::Result<(UserRow, String), TenantStoreError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = Utc::now();
        let now_str = format_utc_ts(now);

        let existing_users: i64 = tx.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        let is_bootstrap = existing_users == 0;

        if !is_bootstrap {
            match params_in.registration_mode {
                RegistrationMode::Disabled | RegistrationMode::InviteOnly => {
                    return Err(TenantStoreError::Forbidden(
                        "self-registration is disabled on this single-operator host".to_string(),
                    ));
                }
                RegistrationMode::Open => {}
            }
        }

        let username = params_in.username.trim().to_ascii_lowercase();
        let email = params_in
            .email
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());

        if username_exists(&tx, &username)? {
            return Err(TenantStoreError::Conflict(format!(
                "username '{username}' is already taken"
            )));
        }
        if let Some(ref em) = email {
            let email_taken: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM users WHERE email IS NOT NULL AND LOWER(email) = LOWER(?1) LIMIT 1",
                    params![em],
                    |r| r.get(0),
                )
                .optional()?;
            if email_taken.is_some() {
                return Err(TenantStoreError::Conflict(
                    "an account with that email already exists".to_string(),
                ));
            }
        }

        let user_id = format!("usr_{}", uuid::Uuid::new_v4().simple());
        tx.execute(
            "INSERT INTO users
             (id, username, email, display_name, avatar_url, password_hash, is_superadmin, disabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, 0, ?7, ?8)",
            params![
                user_id,
                username,
                email,
                params_in.display_name,
                params_in.password_hash,
                if is_bootstrap { 1_i64 } else { 0_i64 },
                now_str,
                now_str,
            ],
        )?;

        let session_id = insert_session_in_tx(
            &tx,
            &user_id,
            params_in.session_token_hash,
            params_in.user_agent,
            params_in.session_ttl_hours,
            now,
        )?;

        tx.commit()?;

        let user = UserRow {
            id: user_id,
            username,
            email,
            display_name: params_in.display_name.to_string(),
            avatar_url: None,
            password_hash: Some(params_in.password_hash.to_string()),
            is_superadmin: is_bootstrap,
            disabled: false,
            created_at: now,
            updated_at: now,
        };
        Ok((user, session_id))
    }

    pub fn create_user_session(
        &self,
        user_id: &str,
        session_token_hash: &str,
        user_agent: Option<&str>,
        session_ttl_hours: u64,
    ) -> std::result::Result<String, TenantStoreError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = Utc::now();
        let session_id = insert_session_in_tx(
            &tx,
            user_id,
            session_token_hash,
            user_agent,
            session_ttl_hours,
            now,
        )?;
        tx.commit()?;
        Ok(session_id)
    }

    pub fn resolve_user_session(&self, token_hash: &str) -> Result<Option<SessionAuthRecord>> {
        let conn = self.lock_read_conn();
        let row = conn
            .query_row(
                "SELECT s.id, s.expires_at, s.last_seen_at,
                        u.id, u.username, u.email, u.display_name, u.avatar_url, u.password_hash,
                        u.is_superadmin, u.disabled, u.created_at, u.updated_at
                 FROM user_sessions s
                 INNER JOIN users u ON u.id = s.user_id
                 WHERE s.token_hash = ?1
                 LIMIT 1",
                params![token_hash],
                |r| {
                    let exp_raw: String = r.get(1)?;
                    let seen_raw: String = r.get(2)?;
                    let created_raw: String = r.get(11)?;
                    let updated_raw: String = r.get(12)?;
                    Ok(SessionAuthRecord {
                        session_id: r.get(0)?,
                        expires_at: parse_utc_ts(&exp_raw),
                        last_seen_at: parse_utc_ts(&seen_raw),
                        user: UserRow {
                            id: r.get(3)?,
                            username: r.get(4)?,
                            email: r.get(5)?,
                            display_name: r.get(6)?,
                            avatar_url: r.get(7)?,
                            password_hash: r.get(8)?,
                            is_superadmin: r.get::<_, i64>(9)? != 0,
                            disabled: r.get::<_, i64>(10)? != 0,
                            created_at: parse_utc_ts(&created_raw),
                            updated_at: parse_utc_ts(&updated_raw),
                        },
                    })
                },
            )
            .optional()?;
        let Some(rec) = row else {
            return Ok(None);
        };
        if rec.user.disabled || rec.expires_at <= Utc::now() {
            return Ok(None);
        }
        Ok(Some(rec))
    }

    pub fn touch_user_session(&self, session_id: &str) -> Result<()> {
        let conn = self.lock_conn();
        let now_str = format_utc_ts(Utc::now());
        conn.execute(
            "UPDATE user_sessions SET last_seen_at = ?2 WHERE id = ?1",
            params![session_id, now_str],
        )?;
        Ok(())
    }

    pub fn revoke_user_session_by_hash(&self, token_hash: &str) -> Result<bool> {
        let conn = self.lock_conn();
        let deleted = conn.execute(
            "DELETE FROM user_sessions WHERE token_hash = ?1",
            params![token_hash],
        )?;
        Ok(deleted > 0)
    }

    pub fn list_user_sessions(
        &self,
        user_id: &str,
        current_session_id: &str,
    ) -> Result<Vec<UserSessionView>> {
        let conn = self.lock_read_conn();
        let now = Utc::now();
        let mut stmt = conn.prepare_cached(
            "SELECT id, user_agent, created_at, last_seen_at, expires_at
             FROM user_sessions
             WHERE user_id = ?1
             ORDER BY last_seen_at DESC",
        )?;
        let rows = stmt
            .query_map(params![user_id], |r| {
                let id: String = r.get(0)?;
                let ua: Option<String> = r.get(1)?;
                let created_raw: String = r.get(2)?;
                let seen_raw: String = r.get(3)?;
                let exp_raw: String = r.get(4)?;
                Ok(UserSessionView {
                    current: id == current_session_id,
                    id,
                    user_agent: ua,
                    created_at: parse_utc_ts(&created_raw),
                    last_seen_at: parse_utc_ts(&seen_raw),
                    expires_at: parse_utc_ts(&exp_raw),
                })
            })?
            .filter_map(std::result::Result::ok)
            .filter(|s| s.expires_at > now)
            .collect();
        Ok(rows)
    }

    pub fn revoke_user_session_by_id(&self, user_id: &str, session_id: &str) -> Result<bool> {
        let conn = self.lock_conn();
        let deleted = conn.execute(
            "DELETE FROM user_sessions WHERE id = ?1 AND user_id = ?2",
            params![session_id, user_id],
        )?;
        Ok(deleted > 0)
    }

    pub fn insert_oauth_login_state(
        &self,
        state: &str,
        provider: &str,
        pkce_verifier: &str,
        redirect_to: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = Utc::now();
        let now_str = format_utc_ts(now);
        let exp_str = format_utc_ts(expires_at);
        tx.execute(
            "DELETE FROM oauth_login_states WHERE expires_at <= ?1",
            params![now_str],
        )?;
        let active_states: i64 =
            tx.query_row("SELECT COUNT(*) FROM oauth_login_states", [], |r| r.get(0))?;
        if usize::try_from(active_states.max(0)).unwrap_or(usize::MAX) >= MAX_ACTIVE_OAUTH_STATES {
            bail!("active oauth login state quota exceeded");
        }
        tx.execute(
            "INSERT INTO oauth_login_states (state, provider, pkce_verifier, redirect_to, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![state, provider, pkce_verifier, redirect_to, exp_str],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn consume_oauth_login_state(
        &self,
        state: &str,
        expected_provider: &str,
    ) -> Result<Option<OAuthLoginStateRow>> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = tx
            .query_row(
                "SELECT state, provider, pkce_verifier, redirect_to, expires_at
                 FROM oauth_login_states WHERE state = ?1 LIMIT 1",
                params![state],
                |r| {
                    let exp_raw: String = r.get(4)?;
                    Ok(OAuthLoginStateRow {
                        state: r.get(0)?,
                        provider: r.get(1)?,
                        pkce_verifier: r.get(2)?,
                        redirect_to: r.get(3)?,
                        expires_at: parse_utc_ts(&exp_raw),
                    })
                },
            )
            .optional()?;
        if row.is_some() {
            tx.execute(
                "DELETE FROM oauth_login_states WHERE state = ?1",
                params![state],
            )?;
        }
        tx.commit()?;

        let Some(rec) = row else {
            return Ok(None);
        };
        if rec.provider != expected_provider || rec.expires_at <= Utc::now() {
            return Ok(None);
        }
        Ok(Some(rec))
    }

    pub fn upsert_oauth_user_and_session(
        &self,
        params_in: OAuthUpsertParams<'_>,
    ) -> std::result::Result<(UserRow, String), TenantStoreError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = Utc::now();
        let now_str = format_utc_ts(now);

        let email_norm = params_in
            .email
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());

        let linked_uid: Option<String> = tx
            .query_row(
                "SELECT user_id FROM oauth_identities WHERE provider = ?1 AND provider_sub = ?2 LIMIT 1",
                params![params_in.provider, params_in.provider_sub],
                |r| r.get(0),
            )
            .optional()?;

        let user_id = if let Some(uid) = linked_uid {
            tx.execute(
                "UPDATE oauth_identities SET email = COALESCE(?3, email), login = COALESCE(?4, login),
                 avatar_url = COALESCE(?5, avatar_url)
                 WHERE provider = ?1 AND provider_sub = ?2",
                params![
                    params_in.provider,
                    params_in.provider_sub,
                    email_norm,
                    params_in.login,
                    params_in.avatar_url,
                ],
            )?;
            uid
        } else {
            let matched_uid: Option<String> = if params_in.email_verified {
                if let Some(ref em) = email_norm {
                    tx.query_row(
                        "SELECT id FROM users WHERE email IS NOT NULL AND LOWER(email) = LOWER(?1) LIMIT 1",
                        params![em],
                        |r| r.get(0),
                    )
                    .optional()?
                } else {
                    None
                }
            } else {
                None
            };

            let uid = if let Some(existing_uid) = matched_uid {
                existing_uid
            } else {
                let existing_users: i64 =
                    tx.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
                let is_bootstrap = existing_users == 0;
                if !is_bootstrap && params_in.registration_mode != RegistrationMode::Open {
                    return Err(TenantStoreError::Forbidden(
                        "new account creation via SSO is disabled on this host".to_string(),
                    ));
                }

                let seed_name = params_in
                    .login
                    .or_else(|| email_norm.as_deref().and_then(|e| e.split('@').next()))
                    .or(params_in.display_name)
                    .unwrap_or("operator");
                let username = allocate_unique_username(&tx, seed_name)?;
                let display_name = params_in
                    .display_name
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&username)
                    .chars()
                    .take(80)
                    .collect::<String>();

                let new_uid = format!("usr_{}", uuid::Uuid::new_v4().simple());
                tx.execute(
                    "INSERT INTO users
                     (id, username, email, display_name, avatar_url, password_hash, is_superadmin, disabled, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, 0, ?7, ?8)",
                    params![
                        new_uid,
                        username,
                        if params_in.email_verified {
                            email_norm.as_deref()
                        } else {
                            None
                        },
                        display_name,
                        params_in.avatar_url,
                        if is_bootstrap { 1_i64 } else { 0_i64 },
                        now_str,
                        now_str,
                    ],
                )?;
                new_uid
            };

            tx.execute(
                "INSERT INTO oauth_identities
                 (provider, provider_sub, user_id, email, login, avatar_url, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    params_in.provider,
                    params_in.provider_sub,
                    uid,
                    email_norm,
                    params_in.login,
                    params_in.avatar_url,
                    now_str,
                ],
            )?;
            uid
        };

        let user: UserRow = tx.query_row(
            "SELECT id, username, email, display_name, avatar_url, password_hash,
                    is_superadmin, disabled, created_at, updated_at
             FROM users WHERE id = ?1",
            params![user_id],
            map_user_row,
        )?;
        if user.disabled {
            return Err(TenantStoreError::Forbidden(
                "account is disabled".to_string(),
            ));
        }

        let session_id = insert_session_in_tx(
            &tx,
            &user.id,
            params_in.session_token_hash,
            params_in.user_agent,
            params_in.session_ttl_hours,
            now,
        )?;
        tx.commit()?;
        Ok((user, session_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tenants::MAX_ACTIVE_SESSIONS_PER_USER;
    use chrono::Duration;

    #[test]
    fn session_and_oauth_state_quotas_prune_expired_then_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let store = KernelStore::open(dir.path(), None, 7).unwrap();
        let (user, first_sid) = store
            .register_operator_user(RegisterUserParams {
                username: "bob",
                email: Some("bob@example.com"),
                display_name: "Bob",
                password_hash: "argon2id-test-hash",
                registration_mode: RegistrationMode::Open,
                session_token_hash: "sess_hash_0",
                user_agent: None,
                session_ttl_hours: 24,
            })
            .unwrap();

        for idx in 1..MAX_ACTIVE_SESSIONS_PER_USER {
            store
                .create_user_session(&user.id, &format!("sess_hash_{idx}"), None, 24)
                .unwrap();
        }
        let overflow_err = store
            .create_user_session(&user.id, "sess_hash_overflow", None, 24)
            .unwrap_err();
        assert!(matches!(overflow_err, TenantStoreError::Conflict(_)));

        let expired_ts = format_utc_ts(Utc::now() - Duration::minutes(5));
        {
            let conn = store.lock_conn();
            conn.execute(
                "UPDATE user_sessions SET expires_at = ?1 WHERE id = ?2",
                params![expired_ts, first_sid],
            )
            .unwrap();
        }
        store
            .create_user_session(&user.id, "sess_hash_after_prune", None, 24)
            .unwrap();

        let future = Utc::now() + Duration::minutes(10);
        for idx in 0..MAX_ACTIVE_OAUTH_STATES {
            store
                .insert_oauth_login_state(
                    &format!("st_{idx}"),
                    "github",
                    "pkce_verifier",
                    "/",
                    future,
                )
                .unwrap();
        }
        assert!(
            store
                .insert_oauth_login_state("st_overflow", "github", "pkce_verifier", "/", future)
                .is_err()
        );

        {
            let conn = store.lock_conn();
            conn.execute(
                "UPDATE oauth_login_states SET expires_at = ?1 WHERE state = 'st_0'",
                params![expired_ts],
            )
            .unwrap();
        }
        store
            .insert_oauth_login_state("st_after_prune", "github", "pkce_verifier", "/", future)
            .unwrap();
    }
}
