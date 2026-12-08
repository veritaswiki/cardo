use super::{
    PulseParams, api_err, auth_error_response, build_resource_uri, emit_gateway_pulse,
    extract_session_token, has_admin_auth_configured, headers_to_btreemap,
};
use crate::state::{KernelState, RuntimeState};
use crate::store::{SessionAuthRecord, UserRow};
use crate::tenant::{OperatorTokenEntry, is_canonical_pat_scope};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use cardo_core::config::AuthSchemeRequirement;
use cardo_core::crypto::hash_token_sha256_hex;
use cardo_core::model::{ErrorClass, Severity, StreamKind};
use cardo_core::module::{AuthPrincipal, AuthRequest, AuthScheme};
use chrono::Utc;

#[derive(Debug, Clone)]
pub enum CallerKind {
    OpenDev,
    LegacyAdmin,
    Operator { user: UserRow, session_id: String },
    ApiToken { token: OperatorTokenEntry },
}

#[derive(Debug, Clone)]
pub struct CallerContext {
    pub kind: CallerKind,
    pub principal: AuthPrincipal,
}

impl CallerContext {
    pub fn can_read_control_plane(&self) -> bool {
        match &self.kind {
            CallerKind::OpenDev | CallerKind::LegacyAdmin => true,
            CallerKind::Operator { user, .. } => !user.disabled,
            CallerKind::ApiToken { token } => {
                token.has_scope("control:read")
                    || token.has_scope("control:plan")
                    || token.has_scope("control:apply")
            }
        }
    }

    pub fn can_plan_control_plane(&self) -> bool {
        match &self.kind {
            CallerKind::OpenDev | CallerKind::LegacyAdmin => true,
            CallerKind::Operator { user, .. } => !user.disabled,
            CallerKind::ApiToken { token } => {
                token.has_scope("control:plan") || token.has_scope("control:apply")
            }
        }
    }

    pub fn can_apply_control_plane(&self) -> bool {
        match &self.kind {
            CallerKind::OpenDev | CallerKind::LegacyAdmin => true,
            CallerKind::Operator { user, .. } => !user.disabled,
            CallerKind::ApiToken { token } => token.has_scope("control:apply"),
        }
    }

    pub fn can_mutate_control_plane(&self) -> bool {
        self.can_plan_control_plane()
    }
}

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
            "authenticated operator session required",
        )),
    }
}

pub async fn require_caller_auth(
    state: &KernelState,
    rt: &RuntimeState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    required_pat_scope: Option<&str>,
) -> std::result::Result<CallerContext, Response> {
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
                    "session_invalid",
                    ErrorClass::AuthDenied,
                    "session expired or revoked",
                ));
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
            let principal = AuthPrincipal {
                subject: format!("user:{}", session.user.username),
                scheme: AuthScheme::AdminSession,
                scopes: vec!["*".to_string()],
                audience: None,
                client_id: Some(session.session_id.clone()),
            };
            return Ok(CallerContext {
                kind: CallerKind::Operator {
                    user: session.user,
                    session_id: session.session_id,
                },
                principal,
            });
        }

        if presented.starts_with("cardo_pat_") {
            let table = state.operator_tokens.load();
            let Some(entry) = table.resolve_pat(&presented).cloned() else {
                return Err(api_err(
                    rt,
                    StatusCode::UNAUTHORIZED,
                    "invalid_api_token",
                    ErrorClass::AuthDenied,
                    "operator API token is invalid, expired, or revoked",
                ));
            };
            if let Some(scope) = required_pat_scope
                && (!is_canonical_pat_scope(scope) || !entry.has_scope(scope))
            {
                return Err(api_err(
                    rt,
                    StatusCode::FORBIDDEN,
                    "insufficient_scope",
                    ErrorClass::AuthDenied,
                    format!("operator API token lacks required scope '{scope}'"),
                ));
            }
            if !entry.permits_route(path) {
                return Err(api_err(
                    rt,
                    StatusCode::FORBIDDEN,
                    "route_not_allowed",
                    ErrorClass::AuthDenied,
                    "operator API token is not permitted on this route",
                ));
            }
            let principal = AuthPrincipal {
                subject: format!("pat:{}", entry.token_id),
                scheme: AuthScheme::StaticBearer,
                scopes: entry.scopes.clone(),
                audience: None,
                client_id: Some(entry.token_id.clone()),
            };
            return Ok(CallerContext {
                kind: CallerKind::ApiToken { token: entry },
                principal,
            });
        }
    }

    if has_admin_auth_configured(rt) {
        let hdrs = headers_to_btreemap(headers);
        let auth_req = AuthRequest {
            method: method.as_str().to_string(),
            path: path.to_string(),
            authorization: hdrs.get("authorization").cloned(),
            headers: hdrs,
            required_scheme: Some(AuthSchemeRequirement::AdminSession),
            resource_uri: Some(build_resource_uri(rt, headers, path)),
        };
        match rt.modules.identity().authenticate(&auth_req).await {
            Ok(principal) => {
                return Ok(CallerContext {
                    kind: CallerKind::LegacyAdmin,
                    principal,
                });
            }
            Err(err) => {
                let summary = format!("{method} {path} admin auth denied");
                emit_gateway_pulse(
                    state,
                    PulseParams {
                        req_id: None,
                        source: "admin".to_string(),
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

    let user_count = match state.with_store(|s| s.count_users()).await {
        Ok(count) => count,
        Err(_) => {
            return Err(api_err(
                rt,
                StatusCode::SERVICE_UNAVAILABLE,
                "auth_store_unavailable",
                ErrorClass::Internal,
                "authentication store unavailable",
            ));
        }
    };
    if user_count > 0 || rt.config.identity.accounts.require_auth {
        return Err(api_err(
            rt,
            StatusCode::UNAUTHORIZED,
            "auth_required",
            ErrorClass::AuthDenied,
            "authentication required; sign in via /api/auth/login or /api/auth/register",
        ));
    }

    Ok(CallerContext {
        kind: CallerKind::OpenDev,
        principal: AuthPrincipal {
            subject: "local-dev".to_string(),
            scheme: AuthScheme::Anonymous,
            scopes: vec!["*".to_string()],
            audience: None,
            client_id: None,
        },
    })
}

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
