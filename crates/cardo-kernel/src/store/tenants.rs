//! Multi-tenant SQLite CRUD for users, OAuth identities, workspaces, RBAC members,
//! invites, user sessions, scoped workspace API tokens, and per-workspace resources.

use super::{DEFAULT_WORKSPACE_ID, KernelStore, format_utc_ts, parse_utc_ts};
use anyhow::{Context, Result};
use cardo_core::config::RegistrationMode;
use cardo_core::crypto::{generate_prefixed_token, hash_token_sha256_hex};
use cardo_core::model::{
    AccountUserView, ApiTokenCreated, ApiTokenView, UserSessionView, WorkspaceInviteCreated,
    WorkspaceInviteView, WorkspaceMemberView, WorkspaceResourcesDoc, WorkspaceRole, WorkspaceView,
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::collections::BTreeSet;

const RESERVED_SLUGS: &[&str] = &[
    DEFAULT_WORKSPACE_ID,
    "api",
    "auth",
    "oauth",
    "mcp",
    "v1",
    "w",
    "cardo",
    "healthz",
];

#[derive(Debug)]
pub enum TenantStoreError {
    Conflict(String),
    Forbidden(String),
    NotFound(String),
    InvalidInput(String),
    Internal(anyhow::Error),
}

impl std::fmt::Display for TenantStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict(m) | Self::Forbidden(m) | Self::NotFound(m) | Self::InvalidInput(m) => {
                f.write_str(m)
            }
            Self::Internal(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for TenantStoreError {}

impl From<anyhow::Error> for TenantStoreError {
    fn from(err: anyhow::Error) -> Self {
        Self::Internal(err)
    }
}

impl From<rusqlite::Error> for TenantStoreError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Internal(anyhow::Error::from(err))
    }
}

#[derive(Debug, Clone)]
pub struct UserRow {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub display_name: String,
    pub avatar_url: Option<String>,
    pub password_hash: Option<String>,
    pub is_superadmin: bool,
    pub disabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl UserRow {
    pub fn to_view(&self, providers: Vec<String>) -> AccountUserView {
        AccountUserView {
            id: self.id.clone(),
            username: self.username.clone(),
            email: self.email.clone(),
            display_name: self.display_name.clone(),
            avatar_url: self.avatar_url.clone(),
            is_superadmin: self.is_superadmin,
            providers,
            created_at: self.created_at,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WorkspaceRow {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub is_personal: bool,
    pub owner_user_id: String,
    pub resources_json: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct SessionAuthRecord {
    pub session_id: String,
    pub user: UserRow,
    pub active_workspace_id: String,
    pub expires_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct OAuthLoginStateRow {
    pub state: String,
    pub provider: String,
    pub pkce_verifier: String,
    pub redirect_to: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct ActiveApiTokenRow {
    pub id: String,
    pub workspace_id: String,
    pub workspace_slug: String,
    pub user_id: String,
    pub name: String,
    pub token_hash: String,
    pub scopes: Vec<String>,
    pub allowed_routes: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

pub struct RegisterUserParams<'a> {
    pub username: &'a str,
    pub email: Option<&'a str>,
    pub display_name: &'a str,
    pub password_hash: &'a str,
    pub invite_code: Option<&'a str>,
    pub registration_mode: RegistrationMode,
    pub session_token_hash: &'a str,
    pub user_agent: Option<&'a str>,
    pub session_ttl_hours: u64,
}

pub struct OAuthUpsertParams<'a> {
    pub provider: &'a str,
    pub provider_sub: &'a str,
    pub email: Option<&'a str>,
    pub email_verified: bool,
    pub login: Option<&'a str>,
    pub display_name: Option<&'a str>,
    pub avatar_url: Option<&'a str>,
    pub registration_mode: RegistrationMode,
    pub session_token_hash: &'a str,
    pub user_agent: Option<&'a str>,
    pub session_ttl_hours: u64,
}

fn map_user_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<UserRow> {
    let created_raw: String = r.get(8)?;
    let updated_raw: String = r.get(9)?;
    Ok(UserRow {
        id: r.get(0)?,
        username: r.get(1)?,
        email: r.get(2)?,
        display_name: r.get(3)?,
        avatar_url: r.get(4)?,
        password_hash: r.get(5)?,
        is_superadmin: r.get::<_, i64>(6)? != 0,
        disabled: r.get::<_, i64>(7)? != 0,
        created_at: parse_utc_ts(&created_raw),
        updated_at: parse_utc_ts(&updated_raw),
    })
}

fn map_workspace_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<WorkspaceRow> {
    let created_raw: String = r.get(6)?;
    let updated_raw: String = r.get(7)?;
    Ok(WorkspaceRow {
        id: r.get(0)?,
        slug: r.get(1)?,
        name: r.get(2)?,
        is_personal: r.get::<_, i64>(3)? != 0,
        owner_user_id: r.get(4)?,
        resources_json: r.get(5)?,
        created_at: parse_utc_ts(&created_raw),
        updated_at: parse_utc_ts(&updated_raw),
    })
}

pub(crate) fn slugify_candidate(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    let truncated = if trimmed.len() > 42 {
        crate::http_util::safe_utf8_prefix(trimmed, 42).trim_matches('-')
    } else {
        trimmed
    };
    if truncated.len() < 2 || RESERVED_SLUGS.contains(&truncated) {
        fallback.to_string()
    } else {
        truncated.to_string()
    }
}

pub(crate) fn validate_explicit_slug(raw: &str) -> std::result::Result<String, TenantStoreError> {
    let slug = raw.trim().to_ascii_lowercase();
    if slug.len() < 2 || slug.len() > 48 {
        return Err(TenantStoreError::InvalidInput(
            "workspace slug must be 2..=48 characters".to_string(),
        ));
    }
    let valid_chars = slug
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !valid_chars || slug.starts_with('-') || slug.ends_with('-') || slug.contains("--") {
        return Err(TenantStoreError::InvalidInput(
            "workspace slug must contain lowercase letters, digits, and single hyphens".to_string(),
        ));
    }
    if RESERVED_SLUGS.contains(&slug.as_str()) {
        return Err(TenantStoreError::InvalidInput(format!(
            "workspace slug '{slug}' is reserved"
        )));
    }
    Ok(slug)
}

fn workspace_slug_exists(tx: &Transaction<'_>, slug: &str) -> rusqlite::Result<bool> {
    let found: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM workspaces WHERE LOWER(slug) = LOWER(?1) LIMIT 1",
            params![slug],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

fn allocate_unique_workspace_slug(
    tx: &Transaction<'_>,
    base_raw: &str,
    fallback: &str,
) -> rusqlite::Result<String> {
    let base = slugify_candidate(base_raw, fallback);
    if !workspace_slug_exists(tx, &base)? {
        return Ok(base);
    }
    for n in 2..=9999u32 {
        let cand = format!("{base}-{n}");
        if !workspace_slug_exists(tx, &cand)? {
            return Ok(cand);
        }
    }
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    Ok(format!(
        "{base}-{}",
        crate::http_util::safe_utf8_prefix(&suffix, 8)
    ))
}

fn username_exists(tx: &Transaction<'_>, username: &str) -> rusqlite::Result<bool> {
    let found: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM users WHERE LOWER(username) = LOWER(?1) LIMIT 1",
            params![username],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

fn allocate_unique_username(tx: &Transaction<'_>, raw: &str) -> rusqlite::Result<String> {
    let mut cleaned = String::new();
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || matches!(lower, '.' | '_' | '-') {
            cleaned.push(lower);
        } else if !cleaned.ends_with('-') && !cleaned.is_empty() {
            cleaned.push('-');
        }
    }
    let base_trimmed = cleaned.trim_matches(|c| matches!(c, '.' | '_' | '-'));
    let base = if base_trimmed.len() < 2 {
        "user".to_string()
    } else if base_trimmed.len() > 36 {
        crate::http_util::safe_utf8_prefix(base_trimmed, 36).to_string()
    } else {
        base_trimmed.to_string()
    };
    if !username_exists(tx, &base)? {
        return Ok(base);
    }
    for n in 2..=9999u32 {
        let cand = format!("{base}-{n}");
        if !username_exists(tx, &cand)? {
            return Ok(cand);
        }
    }
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    Ok(format!(
        "user-{}",
        crate::http_util::safe_utf8_prefix(&suffix, 8)
    ))
}

fn create_personal_workspace_in_tx(
    tx: &Transaction<'_>,
    user_id: &str,
    username: &str,
    now: DateTime<Utc>,
) -> rusqlite::Result<WorkspaceRow> {
    let ws_id = format!("ws_{}", uuid::Uuid::new_v4().simple());
    let slug = allocate_unique_workspace_slug(tx, username, "personal")?;
    let now_str = format_utc_ts(now);
    let empty_resources = serde_json::to_string(&WorkspaceResourcesDoc::default())
        .unwrap_or_else(|_| "{}".to_string());

    tx.execute(
        "INSERT INTO workspaces
         (id, slug, name, is_personal, owner_user_id, resources_json, created_at, updated_at)
         VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6, ?7)",
        params![
            ws_id,
            slug,
            "Personal",
            user_id,
            empty_resources,
            now_str,
            now_str,
        ],
    )?;
    tx.execute(
        "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![ws_id, user_id, WorkspaceRole::Owner.as_str(), now_str],
    )?;

    Ok(WorkspaceRow {
        id: ws_id,
        slug,
        name: "Personal".to_string(),
        is_personal: true,
        owner_user_id: user_id.to_string(),
        resources_json: empty_resources,
        created_at: now,
        updated_at: now,
    })
}

fn redeem_invite_in_tx(
    tx: &Transaction<'_>,
    code: &str,
    user_id: &str,
    now: DateTime<Utc>,
) -> std::result::Result<(String, WorkspaceRole), TenantStoreError> {
    let code_hash = hash_token_sha256_hex(code.trim());
    let row: Option<(String, String, String, i64, i64, String)> = tx
        .query_row(
            "SELECT id, workspace_id, role, max_uses, uses, expires_at
             FROM workspace_invites
             WHERE code_hash = ?1",
            params![code_hash],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()?;
    let Some((inv_id, ws_id, role_str, max_uses, uses, expires_raw)) = row else {
        return Err(TenantStoreError::NotFound(
            "invalid workspace invite code".to_string(),
        ));
    };
    let expires_at = parse_utc_ts(&expires_raw);
    if expires_at <= now {
        return Err(TenantStoreError::InvalidInput(
            "workspace invite code has expired".to_string(),
        ));
    }
    if uses >= max_uses {
        return Err(TenantStoreError::InvalidInput(
            "workspace invite code has reached its maximum uses".to_string(),
        ));
    }
    let role: WorkspaceRole = role_str.parse().unwrap_or(WorkspaceRole::Member);

    let existing_role: Option<String> = tx
        .query_row(
            "SELECT role FROM workspace_members WHERE workspace_id = ?1 AND user_id = ?2",
            params![ws_id, user_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(cur) = existing_role {
        let cur_role: WorkspaceRole = cur.parse().unwrap_or(WorkspaceRole::Viewer);
        return Ok((ws_id, cur_role));
    }

    tx.execute(
        "UPDATE workspace_invites SET uses = uses + 1 WHERE id = ?1",
        params![inv_id],
    )?;
    tx.execute(
        "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![ws_id, user_id, role.as_str(), format_utc_ts(now)],
    )?;
    Ok((ws_id, role))
}

fn load_workspace_view_with_conn(
    conn: &Connection,
    workspace_id: &str,
    user_id: &str,
) -> rusqlite::Result<Option<WorkspaceView>> {
    conn.query_row(
        "SELECT w.id, w.slug, w.name, w.is_personal, m.role, w.created_at,
                (SELECT COUNT(*) FROM workspace_members wm WHERE wm.workspace_id = w.id)
         FROM workspaces w
         INNER JOIN workspace_members m
             ON m.workspace_id = w.id AND m.user_id = ?2
         WHERE w.id = ?1",
        params![workspace_id, user_id],
        |r| {
            let role_raw: String = r.get(4)?;
            let created_raw: String = r.get(5)?;
            let member_count: i64 = r.get(6)?;
            Ok(WorkspaceView {
                id: r.get(0)?,
                slug: r.get(1)?,
                name: r.get(2)?,
                is_personal: r.get::<_, i64>(3)? != 0,
                role: role_raw.parse().unwrap_or(WorkspaceRole::Viewer),
                member_count: usize::try_from(member_count).unwrap_or(1),
                created_at: parse_utc_ts(&created_raw),
            })
        },
    )
    .optional()
}

fn insert_session_in_tx(
    tx: &Transaction<'_>,
    user_id: &str,
    active_workspace_id: &str,
    token_hash: &str,
    user_agent: Option<&str>,
    ttl_hours: u64,
    now: DateTime<Utc>,
) -> rusqlite::Result<String> {
    let session_id = format!("sess_{}", uuid::Uuid::new_v4().simple());
    let expires_at = now + Duration::hours(ttl_hours.clamp(1, 24 * 365) as i64);
    let now_str = format_utc_ts(now);
    let exp_str = format_utc_ts(expires_at);
    let ua_clean = user_agent
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(240).collect::<String>());
    tx.execute(
        "INSERT INTO user_sessions
         (id, token_hash, user_id, active_workspace_id, user_agent, expires_at, created_at, last_seen_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            session_id,
            token_hash,
            user_id,
            active_workspace_id,
            ua_clean,
            exp_str,
            now_str,
            now_str,
        ],
    )?;
    Ok(session_id)
}

fn find_default_workspace_for_user_in_tx(
    tx: &Transaction<'_>,
    user_id: &str,
) -> rusqlite::Result<Option<String>> {
    tx.query_row(
        "SELECT w.id
         FROM workspaces w
         INNER JOIN workspace_members m ON m.workspace_id = w.id
         WHERE m.user_id = ?1
         ORDER BY w.is_personal DESC, w.created_at ASC
         LIMIT 1",
        params![user_id],
        |r| r.get::<_, String>(0),
    )
    .optional()
}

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

    pub fn list_user_workspaces(&self, user_id: &str) -> Result<Vec<WorkspaceView>> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT w.id, w.slug, w.name, w.is_personal, m.role, w.created_at,
                    (SELECT COUNT(*) FROM workspace_members wm WHERE wm.workspace_id = w.id)
             FROM workspaces w
             INNER JOIN workspace_members m ON m.workspace_id = w.id
             WHERE m.user_id = ?1
             ORDER BY w.is_personal DESC, w.created_at ASC",
        )?;
        let rows = stmt
            .query_map(params![user_id], |r| {
                let role_raw: String = r.get(4)?;
                let created_raw: String = r.get(5)?;
                let member_count: i64 = r.get(6)?;
                Ok(WorkspaceView {
                    id: r.get(0)?,
                    slug: r.get(1)?,
                    name: r.get(2)?,
                    is_personal: r.get::<_, i64>(3)? != 0,
                    role: role_raw.parse().unwrap_or(WorkspaceRole::Viewer),
                    member_count: usize::try_from(member_count).unwrap_or(1),
                    created_at: parse_utc_ts(&created_raw),
                })
            })?
            .filter_map(std::result::Result::ok)
            .collect();
        Ok(rows)
    }

    pub fn get_workspace_membership(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<Option<(WorkspaceRow, WorkspaceRole)>> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT w.id, w.slug, w.name, w.is_personal, w.owner_user_id, w.resources_json,
                    w.created_at, w.updated_at, m.role
             FROM workspaces w
             INNER JOIN workspace_members m ON m.workspace_id = w.id
             WHERE w.id = ?1 AND m.user_id = ?2",
        )?;
        stmt.query_row(params![workspace_id, user_id], |r| {
            let ws = map_workspace_row(r)?;
            let role_raw: String = r.get(8)?;
            Ok((ws, role_raw.parse().unwrap_or(WorkspaceRole::Viewer)))
        })
        .optional()
        .context("failed checking workspace membership")
    }

    pub fn create_workspace(
        &self,
        owner_user_id: &str,
        name: &str,
        requested_slug: Option<&str>,
    ) -> std::result::Result<WorkspaceView, TenantStoreError> {
        let clean_name = name.trim();
        if clean_name.is_empty() || clean_name.len() > 80 {
            return Err(TenantStoreError::InvalidInput(
                "workspace name must be 1..=80 characters".to_string(),
            ));
        }

        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let slug = match requested_slug.map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => {
                let validated = validate_explicit_slug(explicit)?;
                if workspace_slug_exists(&tx, &validated)? {
                    return Err(TenantStoreError::Conflict(format!(
                        "workspace slug '{validated}' is already in use"
                    )));
                }
                validated
            }
            None => allocate_unique_workspace_slug(&tx, clean_name, "team")?,
        };

        let now = Utc::now();
        let now_str = format_utc_ts(now);
        let ws_id = format!("ws_{}", uuid::Uuid::new_v4().simple());
        let empty_resources = serde_json::to_string(&WorkspaceResourcesDoc::default())
            .unwrap_or_else(|_| "{}".to_string());

        tx.execute(
            "INSERT INTO workspaces
             (id, slug, name, is_personal, owner_user_id, resources_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, ?7)",
            params![
                ws_id,
                slug,
                clean_name,
                owner_user_id,
                empty_resources,
                now_str,
                now_str,
            ],
        )?;
        tx.execute(
            "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![ws_id, owner_user_id, WorkspaceRole::Owner.as_str(), now_str],
        )?;
        tx.commit()?;

        Ok(WorkspaceView {
            id: ws_id,
            slug,
            name: clean_name.to_string(),
            is_personal: false,
            role: WorkspaceRole::Owner,
            member_count: 1,
            created_at: now,
        })
    }

    pub fn list_workspace_members(&self, workspace_id: &str) -> Result<Vec<WorkspaceMemberView>> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT m.user_id, u.username, u.display_name, u.email, m.role, m.joined_at
             FROM workspace_members m
             INNER JOIN users u ON u.id = m.user_id
             WHERE m.workspace_id = ?1
             ORDER BY m.joined_at ASC",
        )?;
        let mut members: Vec<WorkspaceMemberView> = stmt
            .query_map(params![workspace_id], |r| {
                let role_raw: String = r.get(4)?;
                let joined_raw: String = r.get(5)?;
                Ok(WorkspaceMemberView {
                    user_id: r.get(0)?,
                    username: r.get(1)?,
                    display_name: r.get(2)?,
                    email: r.get(3)?,
                    role: role_raw.parse().unwrap_or(WorkspaceRole::Viewer),
                    joined_at: parse_utc_ts(&joined_raw),
                })
            })?
            .filter_map(std::result::Result::ok)
            .collect();
        members.sort_by(|a, b| {
            b.role
                .rank()
                .cmp(&a.role.rank())
                .then_with(|| a.joined_at.cmp(&b.joined_at))
        });
        Ok(members)
    }

    pub fn update_workspace_member_role(
        &self,
        workspace_id: &str,
        actor_role: WorkspaceRole,
        target_user_id: &str,
        new_role: WorkspaceRole,
    ) -> std::result::Result<WorkspaceMemberView, TenantStoreError> {
        if !actor_role.can_manage_workspace() {
            return Err(TenantStoreError::Forbidden(
                "only workspace owners or admins can update member roles".to_string(),
            ));
        }
        if new_role == WorkspaceRole::Owner && actor_role != WorkspaceRole::Owner {
            return Err(TenantStoreError::Forbidden(
                "only workspace owners can assign owner role".to_string(),
            ));
        }

        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current_role_raw: Option<String> = tx
            .query_row(
                "SELECT role FROM workspace_members WHERE workspace_id = ?1 AND user_id = ?2",
                params![workspace_id, target_user_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(cur_str) = current_role_raw else {
            return Err(TenantStoreError::NotFound(
                "workspace member not found".to_string(),
            ));
        };
        let current_role: WorkspaceRole = cur_str.parse().unwrap_or(WorkspaceRole::Viewer);
        if current_role == WorkspaceRole::Owner && actor_role != WorkspaceRole::Owner {
            return Err(TenantStoreError::Forbidden(
                "admins cannot modify a workspace owner".to_string(),
            ));
        }
        if current_role == WorkspaceRole::Owner && new_role != WorkspaceRole::Owner {
            let owner_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM workspace_members WHERE workspace_id = ?1 AND role = 'owner'",
                params![workspace_id],
                |r| r.get(0),
            )?;
            if owner_count <= 1 {
                return Err(TenantStoreError::InvalidInput(
                    "cannot demote the last owner of a workspace".to_string(),
                ));
            }
        }

        tx.execute(
            "UPDATE workspace_members SET role = ?3 WHERE workspace_id = ?1 AND user_id = ?2",
            params![workspace_id, target_user_id, new_role.as_str()],
        )?;

        let updated = tx.query_row(
            "SELECT m.user_id, u.username, u.display_name, u.email, m.role, m.joined_at
             FROM workspace_members m
             INNER JOIN users u ON u.id = m.user_id
             WHERE m.workspace_id = ?1 AND m.user_id = ?2",
            params![workspace_id, target_user_id],
            |r| {
                let role_raw: String = r.get(4)?;
                let joined_raw: String = r.get(5)?;
                Ok(WorkspaceMemberView {
                    user_id: r.get(0)?,
                    username: r.get(1)?,
                    display_name: r.get(2)?,
                    email: r.get(3)?,
                    role: role_raw.parse().unwrap_or(WorkspaceRole::Viewer),
                    joined_at: parse_utc_ts(&joined_raw),
                })
            },
        )?;
        tx.commit()?;
        Ok(updated)
    }

    pub fn remove_workspace_member(
        &self,
        workspace_id: &str,
        actor_user_id: &str,
        actor_role: WorkspaceRole,
        target_user_id: &str,
    ) -> std::result::Result<(), TenantStoreError> {
        let is_self = actor_user_id == target_user_id;
        if !is_self && !actor_role.can_manage_workspace() {
            return Err(TenantStoreError::Forbidden(
                "only workspace owners or admins can remove members".to_string(),
            ));
        }

        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let ws_meta: Option<(i64, String)> = tx
            .query_row(
                "SELECT is_personal, owner_user_id FROM workspaces WHERE id = ?1",
                params![workspace_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((is_personal_int, owner_uid)) = ws_meta else {
            return Err(TenantStoreError::NotFound(
                "workspace not found".to_string(),
            ));
        };
        if is_personal_int != 0 && owner_uid == target_user_id {
            return Err(TenantStoreError::InvalidInput(
                "cannot remove the owner of a personal workspace".to_string(),
            ));
        }

        let target_role_raw: Option<String> = tx
            .query_row(
                "SELECT role FROM workspace_members WHERE workspace_id = ?1 AND user_id = ?2",
                params![workspace_id, target_user_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(target_role_str) = target_role_raw else {
            return Err(TenantStoreError::NotFound(
                "workspace member not found".to_string(),
            ));
        };
        let target_role: WorkspaceRole = target_role_str.parse().unwrap_or(WorkspaceRole::Viewer);
        if target_role == WorkspaceRole::Owner && actor_role != WorkspaceRole::Owner {
            return Err(TenantStoreError::Forbidden(
                "admins cannot remove a workspace owner".to_string(),
            ));
        }
        if target_role == WorkspaceRole::Owner {
            let owner_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM workspace_members WHERE workspace_id = ?1 AND role = 'owner'",
                params![workspace_id],
                |r| r.get(0),
            )?;
            if owner_count <= 1 {
                return Err(TenantStoreError::InvalidInput(
                    "cannot remove the last owner of a workspace".to_string(),
                ));
            }
        }

        let now_str = format_utc_ts(Utc::now());
        tx.execute(
            "DELETE FROM workspace_members WHERE workspace_id = ?1 AND user_id = ?2",
            params![workspace_id, target_user_id],
        )?;
        // Immediately revoke any API tokens minted by the removed member in this workspace.
        tx.execute(
            "UPDATE workspace_api_tokens
             SET revoked_at = ?3
             WHERE workspace_id = ?1 AND user_id = ?2 AND revoked_at IS NULL",
            params![workspace_id, target_user_id, now_str],
        )?;
        // Re-point any active sessions of the removed user away from this workspace.
        if let Some(fallback_ws) = find_default_workspace_for_user_in_tx(&tx, target_user_id)? {
            tx.execute(
                "UPDATE user_sessions
                 SET active_workspace_id = ?3
                 WHERE user_id = ?1 AND active_workspace_id = ?2",
                params![target_user_id, workspace_id, fallback_ws],
            )?;
        } else {
            tx.execute(
                "DELETE FROM user_sessions WHERE user_id = ?1 AND active_workspace_id = ?2",
                params![target_user_id, workspace_id],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    pub fn list_workspace_invites(&self, workspace_id: &str) -> Result<Vec<WorkspaceInviteView>> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, workspace_id, role, code_preview, expires_at, created_by, max_uses, uses, created_at
             FROM workspace_invites
             WHERE workspace_id = ?1
             ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map(params![workspace_id], |r| {
                let role_raw: String = r.get(2)?;
                let exp_raw: String = r.get(4)?;
                let created_raw: String = r.get(8)?;
                Ok(WorkspaceInviteView {
                    id: r.get(0)?,
                    workspace_id: r.get(1)?,
                    role: role_raw.parse().unwrap_or(WorkspaceRole::Member),
                    code_preview: r.get(3)?,
                    expires_at: parse_utc_ts(&exp_raw),
                    created_by: r.get(5)?,
                    max_uses: u32::try_from(r.get::<_, i64>(6)?).unwrap_or(1),
                    uses: u32::try_from(r.get::<_, i64>(7)?).unwrap_or(0),
                    created_at: parse_utc_ts(&created_raw),
                })
            })?
            .filter_map(std::result::Result::ok)
            .collect();
        Ok(rows)
    }

    pub fn create_workspace_invite(
        &self,
        workspace_id: &str,
        created_by: &str,
        role: WorkspaceRole,
        max_uses: u32,
        expires_in_hours: u64,
    ) -> std::result::Result<WorkspaceInviteCreated, TenantStoreError> {
        if role == WorkspaceRole::Owner {
            return Err(TenantStoreError::InvalidInput(
                "cannot create an invite with owner role".to_string(),
            ));
        }
        let max_uses_clamped = max_uses.clamp(1, 1000);
        let ttl_hours = expires_in_hours.clamp(1, 24 * 30);
        let now = Utc::now();
        let expires_at = now + Duration::hours(ttl_hours as i64);

        let inv_id = format!("inv_{}", uuid::Uuid::new_v4().simple());
        let code = generate_prefixed_token("cardo_inv");
        let code_hash = hash_token_sha256_hex(&code);
        let code_preview = format!("{}...", crate::http_util::safe_utf8_prefix(&code, 14));

        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO workspace_invites
             (id, workspace_id, code_hash, code_preview, role, created_by, max_uses, uses, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9)",
            params![
                inv_id,
                workspace_id,
                code_hash,
                code_preview,
                role.as_str(),
                created_by,
                i64::from(max_uses_clamped),
                format_utc_ts(expires_at),
                format_utc_ts(now),
            ],
        )?;

        Ok(WorkspaceInviteCreated {
            invite: WorkspaceInviteView {
                id: inv_id,
                workspace_id: workspace_id.to_string(),
                role,
                code_preview,
                expires_at,
                created_by: created_by.to_string(),
                max_uses: max_uses_clamped,
                uses: 0,
                created_at: now,
            },
            code,
        })
    }

    pub fn join_workspace_by_invite_code(
        &self,
        user_id: &str,
        code: &str,
    ) -> std::result::Result<WorkspaceView, TenantStoreError> {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            return Err(TenantStoreError::InvalidInput(
                "invite code must not be empty".to_string(),
            ));
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (ws_id, _role) = redeem_invite_in_tx(&tx, trimmed, user_id, Utc::now())?;
        let view = load_workspace_view_with_conn(&tx, &ws_id, user_id)?
            .ok_or_else(|| TenantStoreError::NotFound("workspace not found".to_string()))?;
        tx.commit()?;
        Ok(view)
    }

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
