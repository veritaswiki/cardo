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
use chrono::{DateTime, Utc};

const SESSION_TOUCH_INTERVAL_SECS: i64 = 60;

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
    fn permits_control_plane(&self, scopes: &[&str]) -> bool {
        match &self.kind {
            CallerKind::OpenDev | CallerKind::LegacyAdmin => true,
            CallerKind::Operator { user, .. } => !user.disabled,
            CallerKind::ApiToken { token } => scopes.iter().any(|s| token.has_scope(s)),
        }
    }

    pub fn can_read_control_plane(&self) -> bool {
        self.permits_control_plane(&["control:read", "control:plan", "control:apply"])
    }

    pub fn can_plan_control_plane(&self) -> bool {
        self.permits_control_plane(&["control:plan", "control:apply"])
    }

    pub fn can_apply_control_plane(&self) -> bool {
        self.permits_control_plane(&["control:apply"])
    }

    pub fn can_mutate_control_plane(&self) -> bool {
        self.can_plan_control_plane()
    }
}

fn should_touch_session(last_seen_at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    now.signed_duration_since(last_seen_at).num_seconds() >= SESSION_TOUCH_INTERVAL_SECS
}

async fn resolve_session_by_token(
    state: &KernelState,
    presented: &str,
) -> Option<SessionAuthRecord> {
    let token_hash = hash_token_sha256_hex(presented);
    let rec = state
        .with_store(move |s| s.resolve_user_session(&token_hash))
        .await
        .ok()??;
    if should_touch_session(rec.last_seen_at, Utc::now()) {
        let sid = rec.session_id.clone();
        let _ = state.with_store(move |s| s.touch_user_session(&sid)).await;
    }
    Some(rec)
}

pub async fn resolve_optional_user_session(
    state: &KernelState,
    headers: &HeaderMap,
) -> Option<SessionAuthRecord> {
    let token = extract_session_token(headers)?;
    if !token.starts_with("cardo_sid_") {
        return None;
    }
    resolve_session_by_token(state, &token).await
}

pub async fn require_user_session(
    state: &KernelState,
    rt: &RuntimeState,
    headers: &HeaderMap,
) -> std::result::Result<SessionAuthRecord, Response> {
    resolve_optional_user_session(state, headers)
        .await
        .ok_or_else(|| {
            api_err(
                rt,
                StatusCode::UNAUTHORIZED,
                "auth_required",
                ErrorClass::AuthDenied,
                "authenticated operator session required",
            )
        })
}

fn authenticate_pat(
    state: &KernelState,
    rt: &RuntimeState,
    path: &str,
    presented: &str,
    required_pat_scope: Option<&str>,
) -> std::result::Result<CallerContext, Response> {
    let table = state.operator_tokens.load();
    let Some(entry) = table.resolve_pat(presented).cloned() else {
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
    Ok(CallerContext {
        kind: CallerKind::ApiToken { token: entry },
        principal,
    })
}

async fn authenticate_legacy_admin(
    state: &KernelState,
    rt: &RuntimeState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> std::result::Result<CallerContext, Response> {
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
        Ok(principal) => Ok(CallerContext {
            kind: CallerKind::LegacyAdmin,
            principal,
        }),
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
            Err(auth_error_response(rt, &err))
        }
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
            let Some(session) = resolve_session_by_token(state, &presented).await else {
                return Err(api_err(
                    rt,
                    StatusCode::UNAUTHORIZED,
                    "session_invalid",
                    ErrorClass::AuthDenied,
                    "session expired or revoked",
                ));
            };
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
            return authenticate_pat(state, rt, path, &presented, required_pat_scope);
        }
    }

    if has_admin_auth_configured(rt) {
        return authenticate_legacy_admin(state, rt, method, path, headers).await;
    }

    let user_count = state.with_store(|s| s.count_users()).await.map_err(|_| {
        api_err(
            rt,
            StatusCode::SERVICE_UNAVAILABLE,
            "auth_store_unavailable",
            ErrorClass::Internal,
            "authentication store unavailable",
        )
    })?;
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

#[cfg(test)]
#[path = "auth_tests.rs"]
mod tests;
