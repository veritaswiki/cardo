mod tokens;
mod users;

use super::{format_utc_ts, parse_utc_ts};
use cardo_core::config::RegistrationMode;
use cardo_core::model::AccountUserView;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{OptionalExtension, Transaction, params};

pub const MAX_ACTIVE_OPERATOR_TOKENS_PER_USER: usize = 64;
pub const MAX_ACTIVE_OPERATOR_TOKENS_TOTAL: usize = 1_024;
pub const MAX_LIST_OPERATOR_TOKENS_LIMIT: usize = 512;
pub const MAX_TOKEN_SCOPES: usize = 32;
pub const MAX_TOKEN_ALLOWED_ROUTES: usize = 64;
pub const MAX_TOKEN_ROUTE_BYTES: usize = 256;
pub const MAX_ACTIVE_SESSIONS_PER_USER: usize = 32;
pub const MAX_ACTIVE_SESSIONS_TOTAL: usize = 1_024;
pub const MAX_ACTIVE_OAUTH_STATES: usize = 512;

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
pub struct SessionAuthRecord {
    pub session_id: String,
    pub user: UserRow,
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
pub struct ActiveOperatorTokenRow {
    pub id: String,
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

pub(super) fn map_user_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<UserRow> {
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

pub(super) fn username_exists(tx: &Transaction<'_>, username: &str) -> rusqlite::Result<bool> {
    let found: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM users WHERE LOWER(username) = LOWER(?1) LIMIT 1",
            params![username],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

pub(super) fn allocate_unique_username(
    tx: &Transaction<'_>,
    base_raw: &str,
) -> rusqlite::Result<String> {
    let mut clean = String::new();
    for ch in base_raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || matches!(lower, '-' | '_' | '.') {
            clean.push(lower);
        }
    }
    let trimmed = clean.trim_matches(|c| matches!(c, '-' | '_' | '.'));
    let base = if trimmed.len() < 3 {
        "operator".to_string()
    } else if trimmed.len() > 28 {
        crate::http_util::safe_utf8_prefix(trimmed, 28).to_string()
    } else {
        trimmed.to_string()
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
        "op-{}",
        crate::http_util::safe_utf8_prefix(&suffix, 10)
    ))
}

pub(super) fn insert_session_in_tx(
    tx: &Transaction<'_>,
    user_id: &str,
    session_token_hash: &str,
    user_agent: Option<&str>,
    session_ttl_hours: u64,
    now: DateTime<Utc>,
) -> std::result::Result<String, TenantStoreError> {
    let session_id = format!("sid_{}", uuid::Uuid::new_v4().simple());
    let now_str = format_utc_ts(now);
    tx.execute(
        "DELETE FROM user_sessions WHERE expires_at <= ?1",
        params![now_str],
    )?;
    let user_active: i64 = tx.query_row(
        "SELECT COUNT(*) FROM user_sessions WHERE user_id = ?1",
        params![user_id],
        |r| r.get(0),
    )?;
    if usize::try_from(user_active.max(0)).unwrap_or(usize::MAX) >= MAX_ACTIVE_SESSIONS_PER_USER {
        return Err(TenantStoreError::Conflict(
            "active session quota exceeded for user".to_string(),
        ));
    }
    let total_active: i64 = tx.query_row("SELECT COUNT(*) FROM user_sessions", [], |r| r.get(0))?;
    if usize::try_from(total_active.max(0)).unwrap_or(usize::MAX) >= MAX_ACTIVE_SESSIONS_TOTAL {
        return Err(TenantStoreError::Conflict(
            "active session quota exceeded".to_string(),
        ));
    }
    let ttl = i64::try_from(session_ttl_hours.clamp(1, 24 * 365)).unwrap_or(168);
    let expires_str = format_utc_ts(now + Duration::hours(ttl));
    let ua_clean = user_agent
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| crate::http_util::safe_utf8_prefix(s, 200).to_string());

    tx.execute(
        "INSERT INTO user_sessions (id, token_hash, user_id, user_agent, expires_at, created_at, last_seen_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            session_id,
            session_token_hash,
            user_id,
            ua_clean,
            expires_str,
            now_str,
            now_str,
        ],
    )?;
    Ok(session_id)
}
