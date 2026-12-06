//! User registration, authentication sessions, and OAuth account linking CRUD.

use super::{
    OAuthLoginStateRow, OAuthUpsertParams, RegisterUserParams, SessionAuthRecord, TenantStoreError,
    UserRow, WorkspaceRow, allocate_unique_username, create_personal_workspace_in_tx,
    find_default_workspace_for_user_in_tx, insert_session_in_tx, map_user_row, redeem_invite_in_tx,
    username_exists,
};
use crate::store::{KernelStore, format_utc_ts, parse_utc_ts};
use anyhow::{Context, Result};
use cardo_core::config::RegistrationMode;
use cardo_core::model::UserSessionView;
use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

impl KernelStore {
    pub fn count_users(&self) -> Result<usize> {
        let conn = self.lock_read_conn();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    pub fn find_user_by_identifier(&self, identifier: &str) -> Result<Option<UserRow>> {
        let conn = self.lock_read_conn();
        let trimmed = identifier.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let mut stmt = conn.prepare_cached(
            "SELECT id, username, email, display_name, avatar_url, password_hash,
                    is_superadmin, disabled, created_at, updated_at
             FROM users
             WHERE LOWER(username) = LOWER(?1) OR (email IS NOT NULL AND LOWER(email) = LOWER(?1))
             LIMIT 1",
        )?;
        stmt.query_row(params![trimmed], map_user_row)
            .optional()
            .context("failed querying user by identifier")
    }

    pub fn get_user_by_id(&self, user_id: &str) -> Result<Option<UserRow>> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, username, email, display_name, avatar_url, password_hash,
                    is_superadmin, disabled, created_at, updated_at
             FROM users
             WHERE id = ?1",
        )?;
        stmt.query_row(params![user_id], map_user_row)
            .optional()
            .context("failed querying user by id")
    }

    pub fn list_user_providers(&self, user_id: &str, has_password: bool) -> Result<Vec<String>> {
        let conn = self.lock_read_conn();
        let mut providers = Vec::new();
        if has_password {
            providers.push("password".to_string());
        }
        let mut stmt = conn.prepare_cached(
            "SELECT DISTINCT provider FROM oauth_identities WHERE user_id = ?1 ORDER BY provider ASC",
        )?;
        let oauth_rows = stmt
            .query_map(params![user_id], |r| r.get::<_, String>(0))?
            .filter_map(std::result::Result::ok);
        for p in oauth_rows {
            if !providers.contains(&p) {
                providers.push(p);
            }
        }
        Ok(providers)
    }

    pub fn register_user_with_personal_workspace(
        &self,
        params_in: RegisterUserParams<'_>,
    ) -> std::result::Result<(UserRow, WorkspaceRow, String), TenantStoreError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = Utc::now();
        let now_str = format_utc_ts(now);

        let existing_users: i64 = tx.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        let is_bootstrap = existing_users == 0;

        let invite_clean = params_in
            .invite_code
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if !is_bootstrap {
            match params_in.registration_mode {
                RegistrationMode::Disabled => {
                    return Err(TenantStoreError::Forbidden(
                        "self-registration is disabled on this host".to_string(),
                    ));
                }
                RegistrationMode::InviteOnly => {
                    if invite_clean.is_none() {
                        return Err(TenantStoreError::Forbidden(
                            "a valid workspace invite code is required to register".to_string(),
                        ));
                    }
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

        let personal_ws = create_personal_workspace_in_tx(&tx, &user_id, &username, now)?;

        if let Some(code) = invite_clean {
            let _ = redeem_invite_in_tx(&tx, code, &user_id, now)?;
        }

        let session_id = insert_session_in_tx(
            &tx,
            &user_id,
            &personal_ws.id,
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
        Ok((user, personal_ws, session_id))
    }

    pub fn create_user_session(
        &self,
        user_id: &str,
        preferred_workspace_id: Option<&str>,
        token_hash: &str,
        user_agent: Option<&str>,
        ttl_hours: u64,
    ) -> std::result::Result<(String, String), TenantStoreError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = Utc::now();

        let active_ws_id = match preferred_workspace_id {
            Some(ws) => ws.to_string(),
            None => match find_default_workspace_for_user_in_tx(&tx, user_id)? {
                Some(ws) => ws,
                None => {
                    let uname: String = tx
                        .query_row(
                            "SELECT username FROM users WHERE id = ?1",
                            params![user_id],
                            |r| r.get(0),
                        )
                        .optional()?
                        .ok_or_else(|| TenantStoreError::NotFound("user not found".to_string()))?;
                    create_personal_workspace_in_tx(&tx, user_id, &uname, now)?.id
                }
            },
        };

        let session_id = insert_session_in_tx(
            &tx,
            user_id,
            &active_ws_id,
            token_hash,
            user_agent,
            ttl_hours,
            now,
        )?;
        tx.commit()?;
        Ok((session_id, active_ws_id))
    }

    pub fn resolve_user_session(&self, token_hash: &str) -> Result<Option<SessionAuthRecord>> {
        let conn = self.lock_read_conn();
        let now = Utc::now();
        let mut stmt = conn.prepare_cached(
            "SELECT s.id, s.active_workspace_id, s.expires_at, s.last_seen_at,
                    u.id, u.username, u.email, u.display_name, u.avatar_url, u.password_hash,
                    u.is_superadmin, u.disabled, u.created_at, u.updated_at
             FROM user_sessions s
             INNER JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = ?1
             LIMIT 1",
        )?;
        let row = stmt
            .query_row(params![token_hash], |r| {
                let exp_raw: String = r.get(2)?;
                let last_seen_raw: String = r.get(3)?;
                let created_raw: String = r.get(12)?;
                let updated_raw: String = r.get(13)?;
                Ok(SessionAuthRecord {
                    session_id: r.get(0)?,
                    active_workspace_id: r.get(1)?,
                    expires_at: parse_utc_ts(&exp_raw),
                    last_seen_at: parse_utc_ts(&last_seen_raw),
                    user: UserRow {
                        id: r.get(4)?,
                        username: r.get(5)?,
                        email: r.get(6)?,
                        display_name: r.get(7)?,
                        avatar_url: r.get(8)?,
                        password_hash: r.get(9)?,
                        is_superadmin: r.get::<_, i64>(10)? != 0,
                        disabled: r.get::<_, i64>(11)? != 0,
                        created_at: parse_utc_ts(&created_raw),
                        updated_at: parse_utc_ts(&updated_raw),
                    },
                })
            })
            .optional()?;
        match row {
            Some(rec) if !rec.user.disabled && rec.expires_at > now => Ok(Some(rec)),
            _ => Ok(None),
        }
    }

    pub fn touch_user_session(&self, session_id: &str) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute(
            "UPDATE user_sessions SET last_seen_at = ?2 WHERE id = ?1",
            params![session_id, format_utc_ts(Utc::now())],
        )?;
        Ok(())
    }

    pub fn revoke_user_session_by_hash(&self, token_hash: &str) -> Result<bool> {
        let conn = self.lock_conn();
        let n = conn.execute(
            "DELETE FROM user_sessions WHERE token_hash = ?1",
            params![token_hash],
        )?;
        Ok(n > 0)
    }

    pub fn list_user_sessions(
        &self,
        user_id: &str,
        current_session_id: &str,
    ) -> Result<Vec<UserSessionView>> {
        let conn = self.lock_read_conn();
        let now_str = format_utc_ts(Utc::now());
        let mut stmt = conn.prepare_cached(
            "SELECT id, active_workspace_id, user_agent, created_at, last_seen_at, expires_at
             FROM user_sessions
             WHERE user_id = ?1 AND expires_at > ?2
             ORDER BY last_seen_at DESC, created_at DESC",
        )?;
        let rows = stmt
            .query_map(params![user_id, now_str], |r| {
                let id: String = r.get(0)?;
                let created_raw: String = r.get(3)?;
                let last_seen_raw: String = r.get(4)?;
                let expires_raw: String = r.get(5)?;
                Ok(UserSessionView {
                    current: id == current_session_id,
                    id,
                    active_workspace_id: r.get(1)?,
                    user_agent: r.get(2)?,
                    created_at: parse_utc_ts(&created_raw),
                    last_seen_at: parse_utc_ts(&last_seen_raw),
                    expires_at: parse_utc_ts(&expires_raw),
                })
            })?
            .filter_map(std::result::Result::ok)
            .collect();
        Ok(rows)
    }

    pub fn revoke_user_session_by_id(&self, user_id: &str, session_id: &str) -> Result<bool> {
        let conn = self.lock_conn();
        let n = conn.execute(
            "DELETE FROM user_sessions WHERE id = ?1 AND user_id = ?2",
            params![session_id, user_id],
        )?;
        Ok(n > 0)
    }

    pub fn switch_session_workspace(
        &self,
        session_id: &str,
        user_id: &str,
        workspace_id: &str,
    ) -> std::result::Result<(), TenantStoreError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let is_member: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM workspace_members WHERE workspace_id = ?1 AND user_id = ?2",
                params![workspace_id, user_id],
                |r| r.get(0),
            )
            .optional()?;
        if is_member.is_none() {
            return Err(TenantStoreError::Forbidden(
                "you are not a member of the requested workspace".to_string(),
            ));
        }
        tx.execute(
            "UPDATE user_sessions
             SET active_workspace_id = ?1, last_seen_at = ?2
             WHERE id = ?3 AND user_id = ?4",
            params![workspace_id, format_utc_ts(Utc::now()), session_id, user_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn insert_oauth_login_state(
        &self,
        state: &str,
        provider: &str,
        pkce_verifier: &str,
        redirect_to: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        let conn = self.lock_conn();
        let now_str = format_utc_ts(Utc::now());
        let _ = conn.execute(
            "DELETE FROM oauth_login_states WHERE expires_at < ?1",
            params![now_str],
        );
        conn.execute(
            "INSERT INTO oauth_login_states (state, provider, pkce_verifier, redirect_to, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                state,
                provider,
                pkce_verifier,
                redirect_to,
                format_utc_ts(expires_at),
            ],
        )?;
        Ok(())
    }

    pub fn consume_oauth_login_state(
        &self,
        state: &str,
        provider: &str,
    ) -> Result<Option<OAuthLoginStateRow>> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<OAuthLoginStateRow> = tx
            .query_row(
                "SELECT state, provider, pkce_verifier, redirect_to, expires_at
                 FROM oauth_login_states
                 WHERE state = ?1",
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

        let now = Utc::now();
        match row {
            Some(r) if r.provider == provider && r.expires_at > now => Ok(Some(r)),
            _ => Ok(None),
        }
    }

    pub fn upsert_oauth_user_and_session(
        &self,
        params_in: OAuthUpsertParams<'_>,
    ) -> std::result::Result<(UserRow, String, String), TenantStoreError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = Utc::now();
        let now_str = format_utc_ts(now);

        let clean_email = params_in
            .email
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        let clean_login = params_in
            .login
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let clean_avatar = params_in
            .avatar_url
            .map(str::trim)
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
            .map(String::from);

        // 1. Existing link by (provider, provider_sub)
        let linked_user_id: Option<String> = tx
            .query_row(
                "SELECT user_id FROM oauth_identities WHERE provider = ?1 AND provider_sub = ?2",
                params![params_in.provider, params_in.provider_sub],
                |r| r.get(0),
            )
            .optional()?;

        let user = if let Some(uid) = linked_user_id {
            let u = tx
                .query_row(
                    "SELECT id, username, email, display_name, avatar_url, password_hash,
                            is_superadmin, disabled, created_at, updated_at
                     FROM users WHERE id = ?1",
                    params![uid],
                    map_user_row,
                )
                .optional()?
                .ok_or_else(|| TenantStoreError::NotFound("linked user not found".to_string()))?;
            if u.disabled {
                return Err(TenantStoreError::Forbidden(
                    "account is disabled".to_string(),
                ));
            }
            tx.execute(
                "UPDATE oauth_identities
                 SET email = COALESCE(?3, email),
                     login = COALESCE(?4, login),
                     avatar_url = COALESCE(?5, avatar_url)
                 WHERE provider = ?1 AND provider_sub = ?2",
                params![
                    params_in.provider,
                    params_in.provider_sub,
                    clean_email,
                    clean_login,
                    clean_avatar,
                ],
            )?;
            if u.avatar_url.is_none()
                && let Some(ref av) = clean_avatar
            {
                tx.execute(
                    "UPDATE users SET avatar_url = ?2, updated_at = ?3 WHERE id = ?1",
                    params![u.id, av, now_str],
                )?;
            }
            u
        } else if let Some(ref em) = clean_email
            && params_in.email_verified
            && let Some(existing_user) = tx
                .query_row(
                    "SELECT id, username, email, display_name, avatar_url, password_hash,
                            is_superadmin, disabled, created_at, updated_at
                     FROM users
                     WHERE email IS NOT NULL AND LOWER(email) = LOWER(?1)
                     LIMIT 1",
                    params![em],
                    map_user_row,
                )
                .optional()?
        {
            if existing_user.disabled {
                return Err(TenantStoreError::Forbidden(
                    "account is disabled".to_string(),
                ));
            }
            tx.execute(
                "INSERT INTO oauth_identities
                 (provider, provider_sub, user_id, email, login, avatar_url, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    params_in.provider,
                    params_in.provider_sub,
                    existing_user.id,
                    clean_email,
                    clean_login,
                    clean_avatar,
                    now_str,
                ],
            )?;
            if existing_user.avatar_url.is_none()
                && let Some(ref av) = clean_avatar
            {
                tx.execute(
                    "UPDATE users SET avatar_url = ?2, updated_at = ?3 WHERE id = ?1",
                    params![existing_user.id, av, now_str],
                )?;
            }
            existing_user
        } else {
            // 3. Provision new user (subject to registration_mode unless first bootstrap user)
            let existing_count: i64 =
                tx.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
            let is_bootstrap = existing_count == 0;
            if !is_bootstrap && params_in.registration_mode != RegistrationMode::Open {
                return Err(TenantStoreError::Forbidden(
                    "OAuth self-registration is disabled on this host".to_string(),
                ));
            }

            let candidate_name = clean_login
                .as_deref()
                .or_else(|| clean_email.as_deref().and_then(|e| e.split('@').next()))
                .unwrap_or(params_in.provider);
            let username = allocate_unique_username(&tx, candidate_name)?;
            let display_name = params_in
                .display_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&username)
                .chars()
                .take(80)
                .collect::<String>();

            let user_id = format!("usr_{}", uuid::Uuid::new_v4().simple());
            tx.execute(
                "INSERT INTO users
                 (id, username, email, display_name, avatar_url, password_hash, is_superadmin, disabled, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, 0, ?7, ?8)",
                params![
                    user_id,
                    username,
                    clean_email,
                    display_name,
                    clean_avatar,
                    if is_bootstrap { 1_i64 } else { 0_i64 },
                    now_str,
                    now_str,
                ],
            )?;
            tx.execute(
                "INSERT INTO oauth_identities
                 (provider, provider_sub, user_id, email, login, avatar_url, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    params_in.provider,
                    params_in.provider_sub,
                    user_id,
                    clean_email,
                    clean_login,
                    clean_avatar,
                    now_str,
                ],
            )?;
            let _ = create_personal_workspace_in_tx(&tx, &user_id, &username, now)?;

            UserRow {
                id: user_id,
                username,
                email: clean_email,
                display_name,
                avatar_url: clean_avatar,
                password_hash: None,
                is_superadmin: is_bootstrap,
                disabled: false,
                created_at: now,
                updated_at: now,
            }
        };

        let active_ws_id = match find_default_workspace_for_user_in_tx(&tx, &user.id)? {
            Some(ws) => ws,
            None => create_personal_workspace_in_tx(&tx, &user.id, &user.username, now)?.id,
        };
        let session_id = insert_session_in_tx(
            &tx,
            &user.id,
            &active_ws_id,
            params_in.session_token_hash,
            params_in.user_agent,
            params_in.session_ttl_hours,
            now,
        )?;
        tx.commit()?;
        Ok((user, active_ws_id, session_id))
    }
}
