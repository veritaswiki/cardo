//! Multi-tenant Workspace management, RBAC member governance, invite codes,
//! scoped PAT lifecycle, and per-workspace resource document APIs.

use super::auth::{build_auth_session_state, map_tenant_store_error};
use crate::http_util::{
    PulseParams, api_err, emit_workspace_pulse, read_body_bounded, require_user_session,
};
use crate::state::{KernelState, RuntimeState};
use crate::store::{SessionAuthRecord, WorkspaceRow};
use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use cardo_core::model::{
    ApiEnvelope, ApiTokenCreated, ApiTokenView, AuthSessionState, ErrorClass, Severity, StreamKind,
    WorkspaceInviteCreated, WorkspaceInviteView, WorkspaceMemberView, WorkspaceResourcesDoc,
    WorkspaceRole, WorkspaceView, validate_workspace_resources,
};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
struct CreateWorkspaceBody {
    name: String,
    #[serde(default)]
    slug: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SwitchWorkspaceBody {
    workspace_id: String,
}

#[derive(Debug, Deserialize)]
struct JoinWorkspaceBody {
    code: String,
}

#[derive(Debug, Deserialize)]
struct PatchMemberRoleBody {
    role: WorkspaceRole,
}

#[derive(Debug, Deserialize)]
struct CreateInviteBody {
    role: WorkspaceRole,
    #[serde(default)]
    max_uses: Option<u32>,
    #[serde(default)]
    expires_in_hours: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct CreateTokenBody {
    name: String,
    scopes: Vec<String>,
    #[serde(default)]
    allowed_routes: Vec<String>,
    #[serde(default)]
    expires_in_days: Option<u64>,
}

async fn require_workspace_member(
    state: &KernelState,
    rt: &RuntimeState,
    headers: &HeaderMap,
    workspace_id: &str,
) -> std::result::Result<(SessionAuthRecord, WorkspaceRow, WorkspaceRole), Response> {
    let session = require_user_session(state, rt, headers).await?;
    let ws_db = workspace_id.to_string();
    let uid_db = session.user.id.clone();
    let membership = state
        .with_store(move |s| s.get_workspace_membership(&ws_db, &uid_db))
        .await
        .map_err(|e| {
            api_err(
                rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "membership_check_failed",
                ErrorClass::Internal,
                e.to_string(),
            )
        })?;
    let Some((ws, role)) = membership else {
        return Err(api_err(
            rt,
            StatusCode::FORBIDDEN,
            "workspace_forbidden",
            ErrorClass::AuthDenied,
            "you are not a member of this workspace",
        ));
    };
    Ok((session, ws, role))
}

/// `GET /api/workspaces`
pub(super) async fn api_workspaces_list_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let session = match require_user_session(&state, &rt, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let uid = session.user.id.clone();
    match state
        .with_store(move |s| s.list_user_workspaces(&uid))
        .await
    {
        Ok(list) => Json(ApiEnvelope::<Vec<WorkspaceView>>::ok(list)).into_response(),
        Err(err) => api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "workspaces_list_failed",
            ErrorClass::Internal,
            err.to_string(),
        ),
    }
}

/// `POST /api/workspaces`
pub(super) async fn api_workspaces_create_handler(
    State(state): State<Arc<KernelState>>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    let session = match require_user_session(&state, &rt, &parts.headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let raw_body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let parsed: CreateWorkspaceBody = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_workspace_request",
                ErrorClass::ConfigInvalid,
                "expected JSON body with 'name'",
            );
        }
    };

    let uid = session.user.id.clone();
    let name = parsed.name;
    let slug = parsed.slug;
    let res = state
        .with_store(move |s| Ok(s.create_workspace(&uid, &name, slug.as_deref())))
        .await;

    let created = match res {
        Ok(Ok(ws)) => ws,
        Ok(Err(err)) => return map_tenant_store_error(&rt, err),
        Err(err) => {
            return api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "workspace_create_failed",
                ErrorClass::Internal,
                err.to_string(),
            );
        }
    };

    let _ = state.refresh_tenant_routes().await;

    let summary = format!(
        "user '{}' created workspace '{}' ({})",
        session.user.username, created.name, created.slug
    );
    emit_workspace_pulse(
        &state,
        Some(created.id.clone()),
        None,
        PulseParams {
            req_id: None,
            source: "workspaces".to_string(),
            endpoint_id: Some(created.slug.clone()),
            kind: StreamKind::AuditEvent,
            severity: Severity::Ok,
            status: Some(StatusCode::CREATED.as_u16()),
            err_class: ErrorClass::None,
            ttft_ms: None,
            total_ms: None,
            bytes: None,
            summary: &summary,
        },
    );

    (StatusCode::CREATED, Json(ApiEnvelope::ok(created))).into_response()
}

async fn do_switch_workspace(
    state: Arc<KernelState>,
    rt: &RuntimeState,
    headers: &HeaderMap,
    workspace_id: String,
) -> Response {
    let mut session = match require_user_session(&state, rt, headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let ws_clean = workspace_id.trim().to_string();
    if ws_clean.is_empty() {
        return api_err(
            rt,
            StatusCode::BAD_REQUEST,
            "invalid_workspace_id",
            ErrorClass::ConfigInvalid,
            "workspace_id must not be empty",
        );
    }

    let sid = session.session_id.clone();
    let uid = session.user.id.clone();
    let ws_db = ws_clean.clone();
    let res = state
        .with_store(move |s| Ok(s.switch_session_workspace(&sid, &uid, &ws_db)))
        .await;

    match res {
        Ok(Ok(())) => {
            session.active_workspace_id = ws_clean;
            let payload: AuthSessionState =
                build_auth_session_state(&state, rt, Some(&session), false).await;
            Json(ApiEnvelope::ok(payload)).into_response()
        }
        Ok(Err(err)) => map_tenant_store_error(rt, err),
        Err(err) => api_err(
            rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "workspace_switch_failed",
            ErrorClass::Internal,
            err.to_string(),
        ),
    }
}

/// `POST /api/workspaces/switch` (`{ workspace_id }`)
pub(super) async fn api_workspaces_switch_body_handler(
    State(state): State<Arc<KernelState>>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    let raw_body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let parsed: SwitchWorkspaceBody = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_switch_request",
                ErrorClass::ConfigInvalid,
                "expected JSON body with 'workspace_id'",
            );
        }
    };
    do_switch_workspace(state, &rt, &parts.headers, parsed.workspace_id).await
}

/// `POST /api/workspaces/{id}/switch`
pub(super) async fn api_workspaces_switch_path_handler(
    State(state): State<Arc<KernelState>>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    do_switch_workspace(state, &rt, &headers, workspace_id).await
}

/// `POST /api/workspaces/join` (`{ code }`)
pub(super) async fn api_workspaces_join_handler(
    State(state): State<Arc<KernelState>>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    let session = match require_user_session(&state, &rt, &parts.headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let raw_body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let parsed: JoinWorkspaceBody = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_join_request",
                ErrorClass::ConfigInvalid,
                "expected JSON body with 'code'",
            );
        }
    };

    let uid = session.user.id.clone();
    let code = parsed.code;
    let res = state
        .with_store(move |s| Ok(s.join_workspace_by_invite_code(&uid, &code)))
        .await;

    match res {
        Ok(Ok(view)) => {
            let summary = format!(
                "user '{}' joined workspace '{}' as {}",
                session.user.username, view.slug, view.role
            );
            emit_workspace_pulse(
                &state,
                Some(view.id.clone()),
                None,
                PulseParams {
                    req_id: None,
                    source: "workspaces".to_string(),
                    endpoint_id: Some(view.slug.clone()),
                    kind: StreamKind::AuditEvent,
                    severity: Severity::Ok,
                    status: Some(StatusCode::OK.as_u16()),
                    err_class: ErrorClass::None,
                    ttft_ms: None,
                    total_ms: None,
                    bytes: None,
                    summary: &summary,
                },
            );
            Json(ApiEnvelope::ok(view)).into_response()
        }
        Ok(Err(err)) => map_tenant_store_error(&rt, err),
        Err(err) => api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "workspace_join_failed",
            ErrorClass::Internal,
            err.to_string(),
        ),
    }
}

/// `GET /api/workspaces/{id}/members`
pub(super) async fn api_workspace_members_list_handler(
    State(state): State<Arc<KernelState>>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let (_session, ws, _role) =
        match require_workspace_member(&state, &rt, &headers, &workspace_id).await {
            Ok(t) => t,
            Err(resp) => return resp,
        };
    let ws_id = ws.id;
    match state
        .with_store(move |s| s.list_workspace_members(&ws_id))
        .await
    {
        Ok(members) => Json(ApiEnvelope::<Vec<WorkspaceMemberView>>::ok(members)).into_response(),
        Err(err) => api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "members_list_failed",
            ErrorClass::Internal,
            err.to_string(),
        ),
    }
}

/// `PATCH /api/workspaces/{id}/members/{user_id}`
pub(super) async fn api_workspace_member_patch_handler(
    State(state): State<Arc<KernelState>>,
    Path((workspace_id, target_user_id)): Path<(String, String)>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    let (_session, ws, actor_role) =
        match require_workspace_member(&state, &rt, &parts.headers, &workspace_id).await {
            Ok(t) => t,
            Err(resp) => return resp,
        };
    if !actor_role.can_manage_workspace() {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "forbidden",
            ErrorClass::AuthDenied,
            "only workspace owners or admins can update member roles",
        );
    }

    let raw_body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let parsed: PatchMemberRoleBody = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_role_request",
                ErrorClass::ConfigInvalid,
                "expected JSON body with valid 'role'",
            );
        }
    };

    let ws_id = ws.id;
    let target_uid = target_user_id;
    let new_role = parsed.role;
    let res = state
        .with_store(move |s| {
            Ok(s.update_workspace_member_role(&ws_id, actor_role, &target_uid, new_role))
        })
        .await;

    match res {
        Ok(Ok(member)) => Json(ApiEnvelope::ok(member)).into_response(),
        Ok(Err(err)) => map_tenant_store_error(&rt, err),
        Err(err) => api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "member_update_failed",
            ErrorClass::Internal,
            err.to_string(),
        ),
    }
}

/// `DELETE /api/workspaces/{id}/members/{user_id}`
pub(super) async fn api_workspace_member_delete_handler(
    State(state): State<Arc<KernelState>>,
    Path((workspace_id, target_user_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let (session, ws, actor_role) =
        match require_workspace_member(&state, &rt, &headers, &workspace_id).await {
            Ok(t) => t,
            Err(resp) => return resp,
        };
    let ws_id = ws.id;
    let actor_uid = session.user.id;
    let target_uid = target_user_id.clone();

    let res = state
        .with_store(move |s| {
            Ok(s.remove_workspace_member(&ws_id, &actor_uid, actor_role, &target_uid))
        })
        .await;

    match res {
        Ok(Ok(())) => {
            let _ = state.refresh_tenant_routes().await;
            Json(ApiEnvelope::ok(serde_json::json!({
                "id": target_user_id,
                "removed": true,
                "deleted": true,
            })))
            .into_response()
        }
        Ok(Err(err)) => map_tenant_store_error(&rt, err),
        Err(err) => api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "member_delete_failed",
            ErrorClass::Internal,
            err.to_string(),
        ),
    }
}

/// `GET /api/workspaces/{id}/invites`
pub(super) async fn api_workspace_invites_list_handler(
    State(state): State<Arc<KernelState>>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let (_session, ws, role) =
        match require_workspace_member(&state, &rt, &headers, &workspace_id).await {
            Ok(t) => t,
            Err(resp) => return resp,
        };
    if !role.can_manage_workspace() {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "forbidden",
            ErrorClass::AuthDenied,
            "only workspace owners or admins can list invites",
        );
    }
    let ws_id = ws.id;
    match state
        .with_store(move |s| s.list_workspace_invites(&ws_id))
        .await
    {
        Ok(invites) => Json(ApiEnvelope::<Vec<WorkspaceInviteView>>::ok(invites)).into_response(),
        Err(err) => api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "invites_list_failed",
            ErrorClass::Internal,
            err.to_string(),
        ),
    }
}

/// `POST /api/workspaces/{id}/invites`
pub(super) async fn api_workspace_invites_create_handler(
    State(state): State<Arc<KernelState>>,
    Path(workspace_id): Path<String>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    let (session, ws, role) =
        match require_workspace_member(&state, &rt, &parts.headers, &workspace_id).await {
            Ok(t) => t,
            Err(resp) => return resp,
        };
    if !role.can_manage_workspace() {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "forbidden",
            ErrorClass::AuthDenied,
            "only workspace owners or admins can create invites",
        );
    }

    let raw_body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let parsed: CreateInviteBody = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_invite_request",
                ErrorClass::ConfigInvalid,
                "expected JSON body with 'role'",
            );
        }
    };

    let ws_id = ws.id;
    let created_by = session.user.id;
    let invite_role = parsed.role;
    let max_uses = parsed.max_uses.unwrap_or(1);
    let expires_in_hours = parsed.expires_in_hours.unwrap_or(72);

    let res = state
        .with_store(move |s| {
            Ok(s.create_workspace_invite(
                &ws_id,
                &created_by,
                invite_role,
                max_uses,
                expires_in_hours,
            ))
        })
        .await;

    match res {
        Ok(Ok(created)) => (
            StatusCode::CREATED,
            Json(ApiEnvelope::<WorkspaceInviteCreated>::ok(created)),
        )
            .into_response(),
        Ok(Err(err)) => map_tenant_store_error(&rt, err),
        Err(err) => api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "invite_create_failed",
            ErrorClass::Internal,
            err.to_string(),
        ),
    }
}

/// `GET /api/workspaces/{id}/tokens`
pub(super) async fn api_workspace_tokens_list_handler(
    State(state): State<Arc<KernelState>>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let (_session, ws, _role) =
        match require_workspace_member(&state, &rt, &headers, &workspace_id).await {
            Ok(t) => t,
            Err(resp) => return resp,
        };
    let ws_id = ws.id;
    match state
        .with_store(move |s| s.list_workspace_tokens(&ws_id))
        .await
    {
        Ok(tokens) => Json(ApiEnvelope::<Vec<ApiTokenView>>::ok(tokens)).into_response(),
        Err(err) => api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "tokens_list_failed",
            ErrorClass::Internal,
            err.to_string(),
        ),
    }
}

/// `POST /api/workspaces/{id}/tokens`
pub(super) async fn api_workspace_tokens_create_handler(
    State(state): State<Arc<KernelState>>,
    Path(workspace_id): Path<String>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    let (session, ws, role) =
        match require_workspace_member(&state, &rt, &parts.headers, &workspace_id).await {
            Ok(t) => t,
            Err(resp) => return resp,
        };
    if !role.can_manage_tokens() {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "forbidden",
            ErrorClass::AuthDenied,
            "viewer role cannot mint API tokens",
        );
    }

    let raw_body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let parsed: CreateTokenBody = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_token_request",
                ErrorClass::ConfigInvalid,
                "expected JSON body with 'name' and 'scopes'",
            );
        }
    };

    let ws_id = ws.id.clone();
    let uid = session.user.id.clone();
    let res = state
        .with_store(move |s| {
            Ok(s.create_workspace_token(
                &ws_id,
                &uid,
                &parsed.name,
                parsed.scopes,
                parsed.allowed_routes,
                parsed.expires_in_days,
            ))
        })
        .await;

    let created = match res {
        Ok(Ok(c)) => c,
        Ok(Err(err)) => return map_tenant_store_error(&rt, err),
        Err(err) => {
            return api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "token_create_failed",
                ErrorClass::Internal,
                err.to_string(),
            );
        }
    };

    let _ = state.refresh_tenant_routes().await;

    let summary = format!(
        "user '{}' minted API token '{}' ({})",
        session.user.username, created.token.name, created.token.prefix
    );
    emit_workspace_pulse(
        &state,
        Some(ws.id),
        None,
        PulseParams {
            req_id: None,
            source: "workspaces".to_string(),
            endpoint_id: Some(created.token.id.clone()),
            kind: StreamKind::AuditEvent,
            severity: Severity::Ok,
            status: Some(StatusCode::CREATED.as_u16()),
            err_class: ErrorClass::None,
            ttft_ms: None,
            total_ms: None,
            bytes: None,
            summary: &summary,
        },
    );

    (
        StatusCode::CREATED,
        Json(ApiEnvelope::<ApiTokenCreated>::ok(created)),
    )
        .into_response()
}

/// `DELETE /api/workspaces/{id}/tokens/{token_id}`
pub(super) async fn api_workspace_tokens_delete_handler(
    State(state): State<Arc<KernelState>>,
    Path((workspace_id, token_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let (session, ws, role) =
        match require_workspace_member(&state, &rt, &headers, &workspace_id).await {
            Ok(t) => t,
            Err(resp) => return resp,
        };
    if !role.can_manage_tokens() {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "forbidden",
            ErrorClass::AuthDenied,
            "viewer role cannot revoke API tokens",
        );
    }

    let ws_id = ws.id.clone();
    let tid_db = token_id.clone();
    let actor_uid = session.user.id.clone();
    let res = state
        .with_store(move |s| Ok(s.revoke_workspace_token(&ws_id, &tid_db, &actor_uid, role)))
        .await;

    match res {
        Ok(Ok(())) => {
            let _ = state.refresh_tenant_routes().await;
            let summary = format!(
                "user '{}' revoked API token '{}'",
                session.user.username, token_id
            );
            emit_workspace_pulse(
                &state,
                Some(ws.id),
                None,
                PulseParams {
                    req_id: None,
                    source: "workspaces".to_string(),
                    endpoint_id: Some(token_id.clone()),
                    kind: StreamKind::AuditEvent,
                    severity: Severity::Warn,
                    status: Some(StatusCode::OK.as_u16()),
                    err_class: ErrorClass::None,
                    ttft_ms: None,
                    total_ms: None,
                    bytes: None,
                    summary: &summary,
                },
            );
            Json(ApiEnvelope::ok(serde_json::json!({
                "id": token_id,
                "revoked": true,
                "deleted": true,
            })))
            .into_response()
        }
        Ok(Err(err)) => map_tenant_store_error(&rt, err),
        Err(err) => api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "token_revoke_failed",
            ErrorClass::Internal,
            err.to_string(),
        ),
    }
}

/// `GET /api/workspaces/{id}/resources`
pub(super) async fn api_workspace_resources_get_handler(
    State(state): State<Arc<KernelState>>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let (_session, ws, _role) =
        match require_workspace_member(&state, &rt, &headers, &workspace_id).await {
            Ok(t) => t,
            Err(resp) => return resp,
        };
    let ws_id = ws.id;
    let res = state
        .with_store(move |s| Ok(s.get_workspace_resources(&ws_id)))
        .await;
    match res {
        Ok(Ok(doc)) => Json(ApiEnvelope::<WorkspaceResourcesDoc>::ok(doc)).into_response(),
        Ok(Err(err)) => map_tenant_store_error(&rt, err),
        Err(err) => api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "resources_get_failed",
            ErrorClass::Internal,
            err.to_string(),
        ),
    }
}

/// `PUT /api/workspaces/{id}/resources`
pub(super) async fn api_workspace_resources_put_handler(
    State(state): State<Arc<KernelState>>,
    Path(workspace_id): Path<String>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    let (session, ws, role) =
        match require_workspace_member(&state, &rt, &parts.headers, &workspace_id).await {
            Ok(t) => t,
            Err(resp) => return resp,
        };
    if !role.can_edit_resources() {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "forbidden",
            ErrorClass::AuthDenied,
            "viewer role cannot modify workspace resources",
        );
    }

    let raw_body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let doc: WorkspaceResourcesDoc = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(err) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_workspace_resources",
                ErrorClass::ConfigInvalid,
                format!("invalid WorkspaceResourcesDoc JSON: {err}"),
            );
        }
    };

    let validation_errors = validate_workspace_resources(&doc);
    if !validation_errors.is_empty() {
        return api_err(
            &rt,
            StatusCode::BAD_REQUEST,
            "invalid_workspace_resources",
            ErrorClass::ConfigInvalid,
            validation_errors.join("; "),
        );
    }

    let ws_id = ws.id.clone();
    let doc_for_db = doc.clone();
    let res = state
        .with_store(move |s| Ok(s.put_workspace_resources(&ws_id, &doc_for_db)))
        .await;

    let saved = match res {
        Ok(Ok(d)) => d,
        Ok(Err(err)) => return map_tenant_store_error(&rt, err),
        Err(err) => {
            return api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "resources_save_failed",
                ErrorClass::Internal,
                err.to_string(),
            );
        }
    };

    let _ = state.refresh_tenant_routes().await;

    let summary = format!(
        "user '{}' updated resources for workspace '{}'",
        session.user.username, ws.slug
    );
    emit_workspace_pulse(
        &state,
        Some(ws.id),
        None,
        PulseParams {
            req_id: None,
            source: "workspaces".to_string(),
            endpoint_id: Some(ws.slug),
            kind: StreamKind::AuditEvent,
            severity: Severity::Ok,
            status: Some(StatusCode::OK.as_u16()),
            err_class: ErrorClass::None,
            ttft_ms: None,
            total_ms: None,
            bytes: Some(raw_body.len() as u64),
            summary: &summary,
        },
    );

    Json(ApiEnvelope::<WorkspaceResourcesDoc>::ok(saved)).into_response()
}
