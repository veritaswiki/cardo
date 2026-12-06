//! Workspace lifecycle, RBAC membership management, and invite redemption CRUD.

use super::{
    TenantStoreError, WorkspaceRow, allocate_unique_workspace_slug,
    find_default_workspace_for_user_in_tx, load_workspace_view_with_conn, map_workspace_row,
    redeem_invite_in_tx, validate_explicit_slug, workspace_slug_exists,
};
use crate::store::{KernelStore, format_utc_ts, parse_utc_ts};
use anyhow::{Context, Result};
use cardo_core::crypto::{generate_prefixed_token, hash_token_sha256_hex};
use cardo_core::model::{
    WorkspaceInviteCreated, WorkspaceInviteView, WorkspaceMemberView, WorkspaceResourcesDoc,
    WorkspaceRole, WorkspaceView,
};
use chrono::{Duration, Utc};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

impl KernelStore {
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
}
