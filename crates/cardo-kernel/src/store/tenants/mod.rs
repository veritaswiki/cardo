//! Multi-tenant SQLite CRUD for users, OAuth identities, workspaces, RBAC members,
//! invites, user sessions, scoped workspace API tokens, and per-workspace resources.

use super::{DEFAULT_WORKSPACE_ID, format_utc_ts, parse_utc_ts};
use cardo_core::config::RegistrationMode;
use cardo_core::crypto::hash_token_sha256_hex;
use cardo_core::model::{AccountUserView, WorkspaceResourcesDoc, WorkspaceRole, WorkspaceView};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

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

pub(super) fn map_workspace_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<WorkspaceRow> {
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

pub(super) fn workspace_slug_exists(tx: &Transaction<'_>, slug: &str) -> rusqlite::Result<bool> {
    let found: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM workspaces WHERE LOWER(slug) = LOWER(?1) LIMIT 1",
            params![slug],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

pub(super) fn allocate_unique_workspace_slug(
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
    raw: &str,
) -> rusqlite::Result<String> {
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

pub(super) fn create_personal_workspace_in_tx(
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

pub(super) fn redeem_invite_in_tx(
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

pub(super) fn load_workspace_view_with_conn(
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

pub(super) fn insert_session_in_tx(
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

pub(super) fn find_default_workspace_for_user_in_tx(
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

mod tokens;
mod users;
mod workspaces;
