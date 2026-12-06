//! Multi-tenant authentication, Argon2id registration/login with bounded rate limiting,
//! active session management, and Google / GitHub / OIDC external SSO with PKCE S256
//! and dual cookie + single-use SQLite state validation.

use crate::http_util::{
    PulseParams, api_err, append_set_cookie, build_resource_uri, build_session_cookie_header,
    emit_gateway_pulse, extract_session_token, has_admin_auth_configured, headers_to_btreemap,
    read_body_bounded, resolve_optional_user_session,
};
use crate::state::{KernelState, RuntimeState};
use crate::store::{RegisterUserParams, SessionAuthRecord, TenantStoreError};
use axum::Json;
use axum::extract::{Request, State};
use axum::http::header::HeaderValue;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use cardo_core::config::{AuthSchemeRequirement, ExternalOAuthProviderConfig};
use cardo_core::crypto::{generate_prefixed_token, hash_password_argon2id, hash_token_sha256_hex};
use cardo_core::model::{
    ApiEnvelope, AuthSessionState, ErrorClass, PublicOAuthProviderView, Severity, StreamKind,
};
use cardo_core::module::AuthRequest;
use chrono::{Duration as ChronoDuration, Utc};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
struct RegisterBody {
    username: String,
    password: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    invite_code: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LoginBody {
    #[serde(alias = "identifier")]
    username: String,
    password: String,
}

pub(in crate::api) fn map_tenant_store_error(rt: &RuntimeState, err: TenantStoreError) -> Response {
    match err {
        TenantStoreError::Conflict(msg) => api_err(
            rt,
            StatusCode::CONFLICT,
            "conflict",
            ErrorClass::PolicyBlocked,
            msg,
        ),
        TenantStoreError::Forbidden(msg) => api_err(
            rt,
            StatusCode::FORBIDDEN,
            "forbidden",
            ErrorClass::AuthDenied,
            msg,
        ),
        TenantStoreError::NotFound(msg) => api_err(
            rt,
            StatusCode::NOT_FOUND,
            "not_found",
            ErrorClass::None,
            msg,
        ),
        TenantStoreError::InvalidInput(msg) => api_err(
            rt,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            ErrorClass::ConfigInvalid,
            msg,
        ),
        TenantStoreError::Internal(e) => api_err(
            rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            ErrorClass::Internal,
            e.to_string(),
        ),
    }
}

fn public_oauth_providers(rt: &RuntimeState) -> Vec<PublicOAuthProviderView> {
    if !rt.config.identity.accounts.enabled {
        return Vec::new();
    }
    rt.config
        .identity
        .accounts
        .oauth_providers
        .iter()
        .map(|p| PublicOAuthProviderView {
            id: p.id.clone(),
            kind: p.kind,
            display_name: p.resolved_display_name(),
            start_url: format!("/api/auth/oauth/{}/start", p.id),
        })
        .collect()
}

pub(in crate::api) async fn build_auth_session_state(
    state: &KernelState,
    rt: &RuntimeState,
    user_session: Option<&SessionAuthRecord>,
    legacy_admin_authenticated: bool,
) -> AuthSessionState {
    let user_count = state.with_store(|s| s.count_users()).await.unwrap_or(0);
    let accounts_cfg = &rt.config.identity.accounts;
    let auth_required = has_admin_auth_configured(rt)
        || (accounts_cfg.enabled && (accounts_cfg.require_auth || user_count > 0));
    let setup_required = accounts_cfg.enabled && user_count == 0;
    let oauth_providers = public_oauth_providers(rt);

    if let Some(sess) = user_session {
        let uid = sess.user.id.clone();
        let has_pw = sess.user.password_hash.is_some();
        let (providers, workspaces) = state
            .with_store(move |s| {
                let provs = s.list_user_providers(&uid, has_pw)?;
                let wss = s.list_user_workspaces(&uid)?;
                Ok((provs, wss))
            })
            .await
            .unwrap_or_default();

        let active_workspace = workspaces
            .iter()
            .find(|w| w.id == sess.active_workspace_id)
            .cloned()
            .or_else(|| workspaces.first().cloned());

        return AuthSessionState {
            authenticated: true,
            auth_required,
            setup_required: false,
            registration_mode: accounts_cfg.registration_mode,
            legacy_admin_mode: false,
            user: Some(sess.user.to_view(providers)),
            active_workspace,
            workspaces,
            oauth_providers,
        };
    }

    if legacy_admin_authenticated {
        return AuthSessionState {
            authenticated: true,
            auth_required: true,
            setup_required,
            registration_mode: accounts_cfg.registration_mode,
            legacy_admin_mode: true,
            user: None,
            active_workspace: None,
            workspaces: Vec::new(),
            oauth_providers,
        };
    }

    AuthSessionState {
        authenticated: false,
        auth_required,
        setup_required,
        registration_mode: accounts_cfg.registration_mode,
        legacy_admin_mode: false,
        user: None,
        active_workspace: None,
        workspaces: Vec::new(),
        oauth_providers,
    }
}

async fn check_legacy_admin_authenticated(rt: &RuntimeState, headers: &HeaderMap) -> bool {
    if !has_admin_auth_configured(rt) {
        return false;
    }
    let Some(presented) = extract_session_token(headers) else {
        return false;
    };
    if presented.starts_with("cardo_sid_") || presented.starts_with("cardo_pat_") {
        return false;
    }
    let hdr_map = headers_to_btreemap(headers);
    let auth_req = AuthRequest {
        method: "GET".to_string(),
        path: "/api/auth/session".to_string(),
        authorization: hdr_map.get("authorization").cloned(),
        headers: hdr_map,
        required_scheme: Some(AuthSchemeRequirement::AdminSession),
        resource_uri: Some(build_resource_uri(rt, headers, "/api/auth/session")),
    };
    rt.modules.identity().authenticate(&auth_req).await.is_ok()
}

fn validate_username(raw: &str) -> std::result::Result<String, &'static str> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.len() < 2 || clean.len() > 48 {
        return Err("username must be 2..=48 characters");
    }
    let bytes = clean.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err("username must start with a letter or digit");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("username may only contain letters, digits, '.', '_', and '-'");
    }
    Ok(clean)
}

fn validate_optional_email(raw: Option<&str>) -> std::result::Result<Option<String>, &'static str> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if val.len() > 254 || val.chars().any(char::is_whitespace) {
        return Err("invalid email address");
    }
    let Some((local, domain)) = val.split_once('@') else {
        return Err("invalid email address");
    };
    if local.is_empty() || domain.is_empty() || !domain.contains('.') {
        return Err("invalid email address");
    }
    Ok(Some(val.to_ascii_lowercase()))
}

fn user_agent_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// `GET /api/auth/session` — always public (never 401), returning current session state.
pub(in crate::api) async fn api_auth_session_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let user_session = resolve_optional_user_session(&state, &headers).await;
    let legacy_admin = if user_session.is_none() {
        check_legacy_admin_authenticated(&rt, &headers).await
    } else {
        false
    };
    let payload = build_auth_session_state(&state, &rt, user_session.as_ref(), legacy_admin).await;
    Json(ApiEnvelope::ok(payload)).into_response()
}

/// `POST /api/auth/register` — Argon2id signup, first-user bootstrap, personal workspace provisioning.
pub(in crate::api) async fn api_auth_register_handler(
    State(state): State<Arc<KernelState>>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    if !rt.config.identity.accounts.enabled {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "accounts_disabled",
            ErrorClass::AuthDenied,
            "account authentication is disabled in configuration",
        );
    }

    let (parts, body) = req.into_parts();
    let raw_body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let parsed: RegisterBody = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_register_request",
                ErrorClass::ConfigInvalid,
                "expected JSON body with 'username' and 'password'",
            );
        }
    };

    let username = match validate_username(&parsed.username) {
        Ok(u) => u,
        Err(msg) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_username",
                ErrorClass::ConfigInvalid,
                msg,
            );
        }
    };
    if parsed.password.len() < 8 || parsed.password.len() > 1024 {
        return api_err(
            &rt,
            StatusCode::BAD_REQUEST,
            "invalid_password",
            ErrorClass::ConfigInvalid,
            "password must be 8..=1024 bytes",
        );
    }
    let email = match validate_optional_email(parsed.email.as_deref()) {
        Ok(e) => e,
        Err(msg) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_email",
                ErrorClass::ConfigInvalid,
                msg,
            );
        }
    };
    let display_name = parsed
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&username)
        .chars()
        .take(80)
        .collect::<String>();

    let password_plain = parsed.password;
    let password_hash =
        match tokio::task::spawn_blocking(move || hash_password_argon2id(&password_plain)).await {
            Ok(Ok(h)) => h,
            Ok(Err(e)) => {
                return api_err(
                    &rt,
                    StatusCode::BAD_REQUEST,
                    "password_hash_failed",
                    ErrorClass::ConfigInvalid,
                    e.to_string(),
                );
            }
            Err(_) => {
                return api_err(
                    &rt,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "password_hash_failed",
                    ErrorClass::Internal,
                    "password hashing worker failed",
                );
            }
        };

    let session_token = generate_prefixed_token("cardo_sid");
    let session_token_hash = hash_token_sha256_hex(&session_token);
    let ua = user_agent_header(&parts.headers);
    let reg_mode = rt.config.identity.accounts.registration_mode;
    let ttl_hours = rt.config.identity.accounts.session_ttl_hours.max(1);
    let invite_code = parsed.invite_code.clone();

    let username_db = username.clone();
    let email_db = email.clone();
    let display_db = display_name.clone();
    let token_hash_db = session_token_hash.clone();
    let ua_db = ua.clone();

    let reg_res = state
        .with_store(move |s| {
            Ok(s.register_user_with_personal_workspace(RegisterUserParams {
                username: &username_db,
                email: email_db.as_deref(),
                display_name: &display_db,
                password_hash: &password_hash,
                invite_code: invite_code.as_deref(),
                registration_mode: reg_mode,
                session_token_hash: &token_hash_db,
                user_agent: ua_db.as_deref(),
                session_ttl_hours: ttl_hours,
            }))
        })
        .await;

    let (user, personal_ws, session_id) = match reg_res {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(err)) => return map_tenant_store_error(&rt, err),
        Err(err) => {
            return api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "register_failed",
                ErrorClass::Internal,
                err.to_string(),
            );
        }
    };

    let _ = state.refresh_tenant_routes().await;

    let now = Utc::now();
    let sess_rec = SessionAuthRecord {
        session_id,
        user,
        active_workspace_id: personal_ws.id,
        expires_at: now + ChronoDuration::hours(ttl_hours as i64),
        last_seen_at: now,
    };
    let payload = build_auth_session_state(&state, &rt, Some(&sess_rec), false).await;

    let summary = format!("registered user '{username}' with personal workspace");
    emit_gateway_pulse(
        &state,
        PulseParams {
            req_id: None,
            source: "auth".to_string(),
            endpoint_id: Some("register".to_string()),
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

    let mut resp = (StatusCode::CREATED, Json(ApiEnvelope::ok(payload))).into_response();
    let cookie = build_session_cookie_header(
        &rt,
        &parts.headers,
        &session_token,
        ttl_hours.saturating_mul(3600),
    );
    append_set_cookie(&mut resp, &cookie);
    resp
}

fn find_oauth_provider<'a>(
    rt: &'a RuntimeState,
    provider_id: &str,
) -> Option<&'a ExternalOAuthProviderConfig> {
    let needle = provider_id.trim();
    rt.config
        .identity
        .accounts
        .oauth_providers
        .iter()
        .find(|p| p.id == needle)
}

fn sanitize_relative_redirect(raw: Option<&str>) -> String {
    let Some(s) = raw.map(str::trim) else {
        return "/".to_string();
    };
    if s.starts_with('/') && !s.starts_with("//") && !s.contains('\r') && !s.contains('\n') {
        s.to_string()
    } else {
        "/".to_string()
    }
}

fn redirect_302(location: &str) -> Response {
    let mut resp = Response::new(axum::body::Body::empty());
    *resp.status_mut() = StatusCode::FOUND;
    if let Ok(hv) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, hv);
    }
    resp
}

struct NormalizedOAuthProfile {
    sub: String,
    email: Option<String>,
    email_verified: bool,
    login: Option<String>,
    display_name: Option<String>,
    avatar_url: Option<String>,
}

fn json_string_or_int(val: Option<&serde_json::Value>) -> Option<String> {
    match val {
        Some(serde_json::Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(serde_json::Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

/// exchanges authorization code with PKCE via `build_http_client` honoring proxy chain,
/// fetches Google/GitHub/OIDC userinfo (+ GitHub `/user/emails` fallback), provisions or links
/// user + Personal Workspace, sets HttpOnly session cookie, and 302 redirects to `/`.
mod login;
mod oauth;

pub(in crate::api) use login::{
    api_auth_login_handler, api_auth_logout_handler, api_auth_sessions_delete_handler,
    api_auth_sessions_list_handler,
};
pub(in crate::api) use oauth::{api_auth_oauth_callback_handler, api_auth_oauth_start_handler};
