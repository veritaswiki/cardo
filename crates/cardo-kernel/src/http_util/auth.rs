//! Unified multi-tenant caller & admin authentication helpers (`cardo_sid_`,
//! `cardo_pat_`, legacy admin tokens, and open dev fallback).

use super::{
    PulseParams, api_err, auth_error_response, build_resource_uri, emit_gateway_pulse,
    extract_session_token, has_admin_auth_configured, headers_to_btreemap,
};
use crate::state::{KernelState, RuntimeState};
use crate::store::{DEFAULT_WORKSPACE_ID, SessionAuthRecord, UserRow, WorkspaceRow};
use crate::tenant::TenantTokenEntry;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use cardo_core::config::AuthSchemeRequirement;
use cardo_core::crypto::hash_token_sha256_hex;
use cardo_core::model::{ErrorClass, Severity, StreamKind, WorkspaceRole};
use cardo_core::module::{AuthPrincipal, AuthRequest, AuthScheme};
use chrono::Utc;

#[derive(Debug, Clone)]
pub enum CallerKind {
    OpenDev,
    LegacyAdmin,
    User {
        user: UserRow,
        session_id: String,
        workspace: WorkspaceRow,
    },
    ApiToken {
        token: TenantTokenEntry,
    },
}

#[derive(Debug, Clone)]
pub struct CallerContext {
    pub kind: CallerKind,
    pub workspace_id: String,
    pub role: WorkspaceRole,
    pub principal: AuthPrincipal,
}

impl CallerContext {
    pub fn is_default_workspace(&self) -> bool {
        self.workspace_id == DEFAULT_WORKSPACE_ID
    }

    pub fn can_mutate_control_plane(&self) -> bool {
        match &self.kind {
            CallerKind::OpenDev | CallerKind::LegacyAdmin => true,
            CallerKind::User { user, .. } => {
                self.role.can_edit_resources()
                    && (user.is_superadmin || self.role.can_manage_workspace())
            }
            CallerKind::ApiToken { token } => {
                token.has_scope("control:apply") || token.has_scope("control:plan")
            }
        }
    }
}

/// Resolves an authenticated multi-tenant user session (`cardo_sid_...`).
/// Returns `Ok(None)` when no `cardo_sid_` token is presented or the session is invalid/expired.
pub async fn resolve_optional_user_session(
    state: &KernelState,
    headers: &HeaderMap,
) -> Option<SessionAuthRecord> {
    let token = extract_session_token(headers)?;
    if !token.starts_with("cardo_sid_") {
        return None;
    }
    let token_hash = hash_token_sha256_hex(&token);
    let rec = state
        .with_store(move |s| s.resolve_user_session(&token_hash))
        .await
        .ok()??;
    let now = Utc::now();
    if now.signed_duration_since(rec.last_seen_at).num_seconds() >= 60 {
        let sid = rec.session_id.clone();
        let _ = state.with_store(move |s| s.touch_user_session(&sid)).await;
    }
    Some(rec)
}

/// Requires an authenticated multi-tenant user session (`cardo_sid_...`), returning `401` otherwise.
pub async fn require_user_session(
    state: &KernelState,
    rt: &RuntimeState,
    headers: &HeaderMap,
) -> std::result::Result<SessionAuthRecord, Response> {
    match resolve_optional_user_session(state, headers).await {
        Some(rec) => Ok(rec),
        None => Err(api_err(
            rt,
            StatusCode::UNAUTHORIZED,
            "auth_required",
            ErrorClass::AuthDenied,
            "authenticated user session required",
        )),
    }
}

/// Enforces authentication + workspace isolation on `/api/*` and `/cardo/mcp`:
/// 1. Accepts `cardo_sid_...` user sessions with strict `X-Cardo-Workspace` membership checks (`403` on non-member).
/// 2. Accepts scoped `cardo_pat_...` tokens when `required_pat_scope` is provided.
/// 3. Preserves legacy `admin_bearer_token` / `admin_session_secret` auth on `"default"` workspace.
/// 4. Preserves open dev/test access ONLY when `users == 0 && !accounts.require_auth && !has_admin_auth_configured`.
pub async fn require_caller_auth(
    state: &KernelState,
    rt: &RuntimeState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    required_pat_scope: Option<&str>,
) -> std::result::Result<CallerContext, Response> {
    let requested_ws = headers
        .get("x-cardo-workspace")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    // 1. User Session (`cardo_sid_...`)
    if let Some(presented) = extract_session_token(headers) {
        if presented.starts_with("cardo_sid_") {
            let token_hash = hash_token_sha256_hex(&presented);
            let session_opt = state
                .with_store(move |s| s.resolve_user_session(&token_hash))
                .await
                .ok()
                .flatten();
            let Some(session) = session_opt else {
                return Err(api_err(
                    rt,
                    StatusCode::UNAUTHORIZED,
                    "invalid_session",
                    ErrorClass::AuthDenied,
                    "session expired or invalid",
                ));
            };

            let target_ws_id = requested_ws
                .clone()
                .unwrap_or_else(|| session.active_workspace_id.clone());
            let uid_for_lookup = session.user.id.clone();
            let ws_for_lookup = target_ws_id.clone();
            let membership = state
                .with_store(move |s| s.get_workspace_membership(&ws_for_lookup, &uid_for_lookup))
                .await
                .ok()
                .flatten();

            let (workspace, role) = match membership {
                Some(pair) => pair,
                None if requested_ws.is_some() => {
                    return Err(api_err(
                        rt,
                        StatusCode::FORBIDDEN,
                        "workspace_forbidden",
                        ErrorClass::AuthDenied,
                        "not a member of requested workspace",
                    ));
                }
                None => {
                    // Fallback to caller's first remaining workspace if active workspace was removed.
                    let uid = session.user.id.clone();
                    let fallback = state
                        .with_store(move |s| {
                            let workspaces = s.list_user_workspaces(&uid)?;
                            if let Some(first) = workspaces.first() {
                                s.get_workspace_membership(&first.id, &uid)
                            } else {
                                Ok(None)
                            }
                        })
                        .await
                        .ok()
                        .flatten();
                    match fallback {
                        Some(pair) => pair,
                        None => {
                            return Err(api_err(
                                rt,
                                StatusCode::FORBIDDEN,
                                "workspace_forbidden",
                                ErrorClass::AuthDenied,
                                "no accessible workspace for user",
                            ));
                        }
                    }
                }
            };

            let now = Utc::now();
            if now
                .signed_duration_since(session.last_seen_at)
                .num_seconds()
                >= 60
            {
                let sid = session.session_id.clone();
                let _ = state.with_store(move |s| s.touch_user_session(&sid)).await;
            }

            let ws_id = workspace.id.clone();
            let principal = AuthPrincipal {
                subject: format!("user:{}", session.user.username),
                scheme: AuthScheme::AdminSession,
                scopes: vec![format!("workspace:{}", role.as_str())],
                audience: Some(ws_id.clone()),
                client_id: Some(session.user.id.clone()),
            };
            return Ok(CallerContext {
                kind: CallerKind::User {
                    user: session.user,
                    session_id: session.session_id,
                    workspace,
                },
                workspace_id: ws_id,
                role,
                principal,
            });
        }

        // 2. Scoped Workspace API Token (`cardo_pat_...`)
        if presented.starts_with("cardo_pat_") {
            let table = state.tenant_routes.load();
            let Some(entry) = table.resolve_pat(&presented).cloned() else {
                return Err(api_err(
                    rt,
                    StatusCode::UNAUTHORIZED,
                    "invalid_api_token",
                    ErrorClass::AuthDenied,
                    "API token is invalid, expired, or revoked",
                ));
            };
            if let Some(ref req_ws) = requested_ws
                && req_ws != &entry.workspace_id
            {
                return Err(api_err(
                    rt,
                    StatusCode::FORBIDDEN,
                    "workspace_forbidden",
                    ErrorClass::AuthDenied,
                    "API token is not authorized for requested workspace",
                ));
            }
            match required_pat_scope {
                Some(scope) if entry.has_scope(scope) => {}
                Some(_) => {
                    return Err(api_err(
                        rt,
                        StatusCode::FORBIDDEN,
                        "insufficient_scope",
                        ErrorClass::AuthDenied,
                        "API token lacks required scope",
                    ));
                }
                None => {
                    return Err(api_err(
                        rt,
                        StatusCode::FORBIDDEN,
                        "pat_not_permitted",
                        ErrorClass::AuthDenied,
                        "API token cannot access this endpoint",
                    ));
                }
            }
            let ws_id = entry.workspace_id.clone();
            let principal = AuthPrincipal {
                subject: format!("pat:{}", entry.token_id),
                scheme: AuthScheme::StaticBearer,
                scopes: entry.scopes.clone(),
                audience: Some(ws_id.clone()),
                client_id: Some(entry.token_id.clone()),
            };
            return Ok(CallerContext {
                kind: CallerKind::ApiToken { token: entry },
                workspace_id: ws_id,
                role: WorkspaceRole::Member,
                principal,
            });
        }
    }

    // 3. Legacy Admin Credentials (`admin_bearer_token` / `admin_session_secret`)
    if has_admin_auth_configured(rt) {
        let hdr_map = headers_to_btreemap(headers);
        let effective_scheme = if path.starts_with("/api/")
            && matches!(
                rt.config.control_mcp.auth_scheme,
                AuthSchemeRequirement::AdminBearer | AuthSchemeRequirement::None
            ) {
            AuthSchemeRequirement::AdminSession
        } else {
            rt.config.control_mcp.auth_scheme
        };
        let auth_req = AuthRequest {
            method: method.as_str().to_string(),
            path: path.to_string(),
            authorization: hdr_map.get("authorization").cloned(),
            headers: hdr_map,
            required_scheme: Some(effective_scheme),
            resource_uri: Some(build_resource_uri(rt, headers, path)),
        };
        match rt.modules.identity().authenticate(&auth_req).await {
            Ok(principal) => {
                if let Some(ref req_ws) = requested_ws
                    && req_ws != DEFAULT_WORKSPACE_ID
                {
                    return Err(api_err(
                        rt,
                        StatusCode::FORBIDDEN,
                        "workspace_forbidden",
                        ErrorClass::AuthDenied,
                        "legacy admin credentials are scoped to default workspace only",
                    ));
                }
                return Ok(CallerContext {
                    kind: CallerKind::LegacyAdmin,
                    workspace_id: DEFAULT_WORKSPACE_ID.to_string(),
                    role: WorkspaceRole::Owner,
                    principal,
                });
            }
            Err(err) => {
                let summary = format!("{method} {path} admin auth denied");
                emit_gateway_pulse(
                    state,
                    PulseParams {
                        req_id: None,
                        source: "admin_api".to_string(),
                        endpoint_id: None,
                        kind: StreamKind::AuditEvent,
                        severity: Severity::Warn,
                        status: Some(err.http_status()),
                        err_class: ErrorClass::AuthDenied,
                        ttft_ms: None,
                        total_ms: None,
                        bytes: None,
                        summary: &summary,
                    },
                );
                return Err(auth_error_response(rt, &err));
            }
        }
    }

    // 4. Multi-tenant accounts gate vs backward-compatible open dev mode
    let user_count = state.with_store(|s| s.count_users()).await.unwrap_or(0);
    let auth_required = rt.config.identity.accounts.enabled
        && (rt.config.identity.accounts.require_auth || user_count > 0);
    if auth_required {
        let summary = format!("{method} {path} auth required");
        emit_gateway_pulse(
            state,
            PulseParams {
                req_id: None,
                source: "admin_api".to_string(),
                endpoint_id: None,
                kind: StreamKind::AuditEvent,
                severity: Severity::Warn,
                status: Some(StatusCode::UNAUTHORIZED.as_u16()),
                err_class: ErrorClass::AuthDenied,
                ttft_ms: None,
                total_ms: None,
                bytes: None,
                summary: &summary,
            },
        );
        return Err(api_err(
            rt,
            StatusCode::UNAUTHORIZED,
            "auth_required",
            ErrorClass::AuthDenied,
            "authentication required",
        ));
    }

    Ok(CallerContext {
        kind: CallerKind::OpenDev,
        workspace_id: DEFAULT_WORKSPACE_ID.to_string(),
        role: WorkspaceRole::Owner,
        principal: AuthPrincipal {
            subject: "local-admin".to_string(),
            scheme: AuthScheme::Anonymous,
            scopes: vec!["cardo:admin".to_string()],
            audience: None,
            client_id: None,
        },
    })
}

/// Backward-compatible wrapper preserving `require_admin_auth` call sites while enforcing
/// multi-tenant session & RBAC rules.
pub async fn require_admin_auth(
    state: &KernelState,
    rt: &RuntimeState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> std::result::Result<AuthPrincipal, Response> {
    require_caller_auth(state, rt, method, path, headers, None)
        .await
        .map(|ctx| ctx.principal)
}
