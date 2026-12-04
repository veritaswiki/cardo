//! Multi-tenant authentication, Argon2id registration/login with bounded rate limiting,
//! active session management, and Google / GitHub / OIDC external SSO with PKCE S256
//! and dual cookie + single-use SQLite state validation.

use crate::http_util::{
    OAUTH_STATE_COOKIE_NAME, PulseParams, api_err, append_set_cookie,
    build_clear_session_cookie_header, build_oauth_state_cookie_header, build_resource_uri,
    build_session_cookie_header, emit_gateway_pulse, extract_cookie_value, extract_session_token,
    has_admin_auth_configured, headers_to_btreemap, read_body_bounded, require_user_session,
    resolve_optional_user_session, resolve_public_base_url, scrub_text,
};
use crate::state::{KernelState, RuntimeState, resolve_secret_value};
use crate::store::{OAuthUpsertParams, RegisterUserParams, SessionAuthRecord, TenantStoreError};
use axum::Json;
use axum::extract::{Path, Query, Request, State};
use axum::http::header::HeaderValue;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use cardo_core::CARDO_VERSION;
use cardo_core::config::{
    AuthSchemeRequirement, ExternalOAuthKind, ExternalOAuthProviderConfig, OutboundLane,
    classify_outbound_lane,
};
use cardo_core::crypto::{
    constant_time_str_eq, generate_prefixed_token, hash_password_argon2id, hash_token_sha256_hex,
    pkce_s256_challenge, random_base64url, verify_password_argon2id,
};
use cardo_core::model::{
    ApiEnvelope, AuthSessionState, ErrorClass, PublicOAuthProviderView, Severity, StreamKind,
    UserSessionView,
};
use cardo_core::module::AuthRequest;
use cardo_core::update::build_http_client;
use chrono::{Duration as ChronoDuration, Utc};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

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

pub(super) fn map_tenant_store_error(rt: &RuntimeState, err: TenantStoreError) -> Response {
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

pub(super) async fn build_auth_session_state(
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
pub(super) async fn api_auth_session_handler(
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
pub(super) async fn api_auth_register_handler(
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

/// `POST /api/auth/login` — username or email + Argon2id verification + bounded rate limiting (`429`).
pub(super) async fn api_auth_login_handler(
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
    let parsed: LoginBody = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_login_request",
                ErrorClass::ConfigInvalid,
                "expected JSON body with 'username' and 'password'",
            );
        }
    };

    let identifier = parsed.username.trim().to_string();
    if identifier.is_empty() || parsed.password.is_empty() {
        return api_err(
            &rt,
            StatusCode::BAD_REQUEST,
            "invalid_login_request",
            ErrorClass::ConfigInvalid,
            "username and password are required",
        );
    }

    let rate_key = identifier.to_ascii_lowercase();
    if let Err(retry_after) = state.login_limiter.check_allowed(&rate_key) {
        let mut resp = api_err(
            &rt,
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            ErrorClass::RateLimited,
            "too many failed login attempts; retry later",
        );
        if let Ok(hv) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, hv);
        }
        return resp;
    }

    let id_for_db = identifier.clone();
    let user_opt = match state
        .with_store(move |s| s.find_user_by_identifier(&id_for_db))
        .await
    {
        Ok(u) => u,
        Err(err) => {
            return api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "login_failed",
                ErrorClass::Internal,
                err.to_string(),
            );
        }
    };

    let Some(user) = user_opt else {
        state.login_limiter.record_failure(&rate_key);
        return api_err(
            &rt,
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            ErrorClass::AuthDenied,
            "invalid username or password",
        );
    };

    if user.disabled {
        state.login_limiter.record_failure(&rate_key);
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "account_disabled",
            ErrorClass::AuthDenied,
            "account is disabled",
        );
    }

    let Some(phc_hash) = user.password_hash.clone() else {
        state.login_limiter.record_failure(&rate_key);
        return api_err(
            &rt,
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            ErrorClass::AuthDenied,
            "invalid username or password",
        );
    };

    let pw = parsed.password;
    let verified = tokio::task::spawn_blocking(move || verify_password_argon2id(&pw, &phc_hash))
        .await
        .unwrap_or(false);
    if !verified {
        state.login_limiter.record_failure(&rate_key);
        let summary = format!("failed login attempt for '{}'", user.username);
        emit_gateway_pulse(
            &state,
            PulseParams {
                req_id: None,
                source: "auth".to_string(),
                endpoint_id: Some("login".to_string()),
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
        return api_err(
            &rt,
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            ErrorClass::AuthDenied,
            "invalid username or password",
        );
    }

    state.login_limiter.record_success(&rate_key);

    let session_token = generate_prefixed_token("cardo_sid");
    let session_token_hash = hash_token_sha256_hex(&session_token);
    let ttl_hours = rt.config.identity.accounts.session_ttl_hours.max(1);
    let ua = user_agent_header(&parts.headers);
    let uid_db = user.id.clone();
    let hash_db = session_token_hash.clone();
    let ua_db = ua.clone();

    let created = state
        .with_store(move |s| {
            Ok(s.create_user_session(&uid_db, None, &hash_db, ua_db.as_deref(), ttl_hours))
        })
        .await;

    let (session_id, active_workspace_id) = match created {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => return map_tenant_store_error(&rt, err),
        Err(err) => {
            return api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "login_failed",
                ErrorClass::Internal,
                err.to_string(),
            );
        }
    };

    let now = Utc::now();
    let sess_rec = SessionAuthRecord {
        session_id,
        user: user.clone(),
        active_workspace_id,
        expires_at: now + ChronoDuration::hours(ttl_hours as i64),
        last_seen_at: now,
    };
    let payload = build_auth_session_state(&state, &rt, Some(&sess_rec), false).await;

    let summary = format!("user '{}' logged in", user.username);
    emit_gateway_pulse(
        &state,
        PulseParams {
            req_id: None,
            source: "auth".to_string(),
            endpoint_id: Some("login".to_string()),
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

    let mut resp = Json(ApiEnvelope::ok(payload)).into_response();
    let cookie = build_session_cookie_header(
        &rt,
        &parts.headers,
        &session_token,
        ttl_hours.saturating_mul(3600),
    );
    append_set_cookie(&mut resp, &cookie);
    resp
}

/// `POST /api/auth/logout` — revokes current user session, clears cookie, returns unauthenticated state.
pub(super) async fn api_auth_logout_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    if let Some(tok) = extract_session_token(&headers)
        && tok.starts_with("cardo_sid_")
    {
        let hash = hash_token_sha256_hex(&tok);
        let _ = state
            .with_store(move |s| s.revoke_user_session_by_hash(&hash))
            .await;
    }

    let payload = build_auth_session_state(&state, &rt, None, false).await;
    let mut resp = Json(ApiEnvelope::ok(payload)).into_response();
    let clear_cookie = build_clear_session_cookie_header(&rt, &headers);
    append_set_cookie(&mut resp, &clear_cookie);
    resp
}

/// `GET /api/auth/sessions` — lists active non-expired sessions for the authenticated user.
pub(super) async fn api_auth_sessions_list_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let session = match require_user_session(&state, &rt, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let uid = session.user.id.clone();
    let cur_sid = session.session_id.clone();
    match state
        .with_store(move |s| s.list_user_sessions(&uid, &cur_sid))
        .await
    {
        Ok(sessions) => Json(ApiEnvelope::<Vec<UserSessionView>>::ok(sessions)).into_response(),
        Err(err) => api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "sessions_list_failed",
            ErrorClass::Internal,
            err.to_string(),
        ),
    }
}

/// `DELETE /api/auth/sessions/{id}` — revokes a session belonging to the authenticated user.
pub(super) async fn api_auth_sessions_delete_handler(
    State(state): State<Arc<KernelState>>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let session = match require_user_session(&state, &rt, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let is_current = session.session_id == session_id;
    let uid = session.user.id.clone();
    let sid_db = session_id.clone();
    match state
        .with_store(move |s| s.revoke_user_session_by_id(&uid, &sid_db))
        .await
    {
        Ok(true) => {
            let mut resp = Json(ApiEnvelope::ok(serde_json::json!({
                "id": session_id,
                "revoked": true,
                "deleted": true,
            })))
            .into_response();
            if is_current {
                let clear = build_clear_session_cookie_header(&rt, &headers);
                append_set_cookie(&mut resp, &clear);
            }
            resp
        }
        Ok(false) => api_err(
            &rt,
            StatusCode::NOT_FOUND,
            "session_not_found",
            ErrorClass::None,
            "session not found",
        ),
        Err(err) => api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "session_delete_failed",
            ErrorClass::Internal,
            err.to_string(),
        ),
    }
}

// ---------------------------------------------------------------------------
// External OAuth / OIDC SSO (`Google`, `GitHub`, `OIDC`)
// ---------------------------------------------------------------------------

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

/// `GET /api/auth/oauth/{provider}/start` — generates random state + PKCE S256 verifier,
/// persists state row in SQLite, sets HttpOnly `cardo_oauth_state` cookie, and 302 redirects to IdP.
pub(super) async fn api_auth_oauth_start_handler(
    State(state): State<Arc<KernelState>>,
    Path(provider_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    if !rt.config.identity.accounts.enabled {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "accounts_disabled",
            ErrorClass::AuthDenied,
            "account authentication is disabled",
        );
    }
    let Some(provider) = find_oauth_provider(&rt, &provider_id).cloned() else {
        return api_err(
            &rt,
            StatusCode::NOT_FOUND,
            "oauth_provider_not_found",
            ErrorClass::None,
            "unknown OAuth provider",
        );
    };
    let Some(authorize_base) = provider.resolved_authorize_url() else {
        return api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "oauth_provider_misconfigured",
            ErrorClass::ConfigInvalid,
            "OAuth provider missing authorize_url",
        );
    };

    let oauth_state = random_base64url(24);
    let pkce_verifier = random_base64url(32);
    let code_challenge = pkce_s256_challenge(&pkce_verifier);
    let redirect_to = sanitize_relative_redirect(query.get("next").map(String::as_str));
    let expires_at = Utc::now() + ChronoDuration::minutes(10);

    let st_db = oauth_state.clone();
    let prov_db = provider.id.clone();
    let ver_db = pkce_verifier.clone();
    let redir_db = redirect_to.clone();
    if let Err(err) = state
        .with_store(move |s| {
            s.insert_oauth_login_state(&st_db, &prov_db, &ver_db, &redir_db, expires_at)
        })
        .await
    {
        return api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "oauth_state_persist_failed",
            ErrorClass::Internal,
            err.to_string(),
        );
    }

    let public_base = resolve_public_base_url(&rt, &headers);
    let callback_url = format!("{public_base}/api/auth/oauth/{}/callback", provider.id);
    let scopes = provider.resolved_scopes().join(" ");

    let Ok(mut authorize_url) = reqwest::Url::parse(authorize_base) else {
        return api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "oauth_provider_misconfigured",
            ErrorClass::ConfigInvalid,
            "invalid authorize_url on OAuth provider",
        );
    };
    {
        let mut qp = authorize_url.query_pairs_mut();
        qp.append_pair("response_type", "code")
            .append_pair("client_id", &provider.client_id)
            .append_pair("redirect_uri", &callback_url)
            .append_pair("scope", &scopes)
            .append_pair("state", &oauth_state)
            .append_pair("code_challenge", &code_challenge)
            .append_pair("code_challenge_method", "S256");
    }

    let mut resp = redirect_302(authorize_url.as_str());
    let state_cookie = build_oauth_state_cookie_header(&rt, &headers, &oauth_state, 600);
    append_set_cookie(&mut resp, &state_cookie);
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

/// `GET /api/auth/oauth/{provider}/callback` — validates dual cookie + single-use DB state,
/// exchanges authorization code with PKCE via `build_http_client` honoring proxy chain,
/// fetches Google/GitHub/OIDC userinfo (+ GitHub `/user/emails` fallback), provisions or links
/// user + Personal Workspace, sets HttpOnly session cookie, and 302 redirects to `/`.
pub(super) async fn api_auth_oauth_callback_handler(
    State(state): State<Arc<KernelState>>,
    Path(provider_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let clear_state_cookie = build_oauth_state_cookie_header(&rt, &headers, "", 0);

    if !rt.config.identity.accounts.enabled {
        let mut resp = api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "accounts_disabled",
            ErrorClass::AuthDenied,
            "account authentication is disabled",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    }

    let Some(provider) = find_oauth_provider(&rt, &provider_id).cloned() else {
        let mut resp = api_err(
            &rt,
            StatusCode::NOT_FOUND,
            "oauth_provider_not_found",
            ErrorClass::None,
            "unknown OAuth provider",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    };

    if let Some(idp_err) = query
        .get("error")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let clean = scrub_text(&rt, idp_err);
        let mut dest = reqwest::Url::parse("http://cardo.example/").ok();
        let location = if let Some(ref mut u) = dest {
            u.query_pairs_mut().append_pair("auth_error", &clean);
            format!("/?{}", u.query().unwrap_or("auth_error=oauth_denied"))
        } else {
            "/?auth_error=oauth_denied".to_string()
        };
        let mut resp = redirect_302(&location);
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    }

    let Some(query_state) = query
        .get("state")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        let mut resp = api_err(
            &rt,
            StatusCode::BAD_REQUEST,
            "invalid_oauth_state",
            ErrorClass::AuthDenied,
            "missing OAuth state parameter",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    };

    let Some(cookie_state) = extract_cookie_value(&headers, OAUTH_STATE_COOKIE_NAME) else {
        let mut resp = api_err(
            &rt,
            StatusCode::BAD_REQUEST,
            "invalid_oauth_state",
            ErrorClass::AuthDenied,
            "missing OAuth state cookie",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    };

    if !constant_time_str_eq(query_state, &cookie_state) {
        let mut resp = api_err(
            &rt,
            StatusCode::BAD_REQUEST,
            "invalid_oauth_state",
            ErrorClass::AuthDenied,
            "OAuth state cookie mismatch",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    }

    let st_db = query_state.to_string();
    let prov_db = provider.id.clone();
    let consumed_state = match state
        .with_store(move |s| s.consume_oauth_login_state(&st_db, &prov_db))
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            let mut resp = api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_oauth_state",
                ErrorClass::AuthDenied,
                "OAuth state is invalid, expired, or already used",
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
        Err(err) => {
            let mut resp = api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "oauth_state_lookup_failed",
                ErrorClass::Internal,
                err.to_string(),
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
    };

    let Some(code) = query
        .get("code")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        let mut resp = api_err(
            &rt,
            StatusCode::BAD_REQUEST,
            "missing_oauth_code",
            ErrorClass::AuthDenied,
            "missing OAuth authorization code",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    };

    let (Some(token_url), Some(userinfo_url)) = (
        provider.resolved_token_url(),
        provider.resolved_userinfo_url(),
    ) else {
        let mut resp = api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "oauth_provider_misconfigured",
            ErrorClass::ConfigInvalid,
            "OAuth provider missing token_url or userinfo_url",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    };

    let client_secret = match resolve_secret_value(&rt, &provider.client_secret_ref) {
        Ok(s) => s,
        Err(_) => {
            let mut resp = api_err(
                &rt,
                StatusCode::SERVICE_UNAVAILABLE,
                "oauth_secret_unavailable",
                ErrorClass::AuthDenied,
                "OAuth client secret unavailable from vault_ref",
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
    };

    let effective_proxy = provider
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if classify_outbound_lane(token_url, &rt.config.outbound) == OutboundLane::External {
                rt.config
                    .outbound
                    .external_proxy_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            } else {
                None
            }
        });

    let http_client = match build_http_client(
        &format!("cardo/{CARDO_VERSION}"),
        effective_proxy,
        Duration::from_secs(15),
        true,
        true,
    ) {
        Ok(c) => c,
        Err(err) => {
            let mut resp = api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "oauth_http_client_failed",
                ErrorClass::Internal,
                err.to_string(),
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
    };

    let public_base = resolve_public_base_url(&rt, &headers);
    let callback_url = format!("{public_base}/api/auth/oauth/{}/callback", provider.id);

    // 1. Exchange authorization code for access_token
    let form_params = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", callback_url.as_str()),
        ("client_id", provider.client_id.as_str()),
        ("client_secret", client_secret.as_str()),
        ("code_verifier", consumed_state.pkce_verifier.as_str()),
    ];
    let token_resp = match http_client
        .post(token_url)
        .header(header::ACCEPT, "application/json")
        .form(&form_params)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            let mut resp = api_err(
                &rt,
                StatusCode::BAD_GATEWAY,
                "oauth_token_exchange_failed",
                ErrorClass::UpstreamError,
                format!("OAuth token endpoint unreachable: {}", err.without_url()),
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
    };

    let token_status = token_resp.status();
    let token_text = token_resp.text().await.unwrap_or_default();
    if !token_status.is_success() {
        let mut resp = api_err(
            &rt,
            StatusCode::BAD_GATEWAY,
            "oauth_token_exchange_failed",
            ErrorClass::UpstreamError,
            format!(
                "OAuth token exchange failed with HTTP {}",
                token_status.as_u16()
            ),
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    }

    let access_token = serde_json::from_str::<serde_json::Value>(&token_text)
        .ok()
        .and_then(|v| {
            v.get("access_token")
                .and_then(serde_json::Value::as_str)
                .map(String::from)
        })
        .or_else(|| {
            // Fallback for x-www-form-urlencoded token responses
            reqwest::Url::parse(&format!("http://cardo.example/?{token_text}"))
                .ok()
                .and_then(|u| {
                    u.query_pairs()
                        .find(|(k, _)| k == "access_token")
                        .map(|(_, v)| v.into_owned())
                })
        });

    let Some(access_token) = access_token.filter(|s| !s.trim().is_empty()) else {
        let mut resp = api_err(
            &rt,
            StatusCode::BAD_GATEWAY,
            "oauth_missing_access_token",
            ErrorClass::UpstreamError,
            "OAuth token response did not contain an access_token",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    };

    // 2. Fetch userinfo profile (+ GitHub `/user/emails` fallback)
    let userinfo_resp = match http_client
        .get(userinfo_url)
        .header(header::ACCEPT, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            let mut resp = api_err(
                &rt,
                StatusCode::BAD_GATEWAY,
                "oauth_userinfo_failed",
                ErrorClass::UpstreamError,
                format!("OAuth userinfo endpoint unreachable: {}", err.without_url()),
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
    };
    if !userinfo_resp.status().is_success() {
        let mut resp = api_err(
            &rt,
            StatusCode::BAD_GATEWAY,
            "oauth_userinfo_failed",
            ErrorClass::UpstreamError,
            format!(
                "OAuth userinfo failed with HTTP {}",
                userinfo_resp.status().as_u16()
            ),
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    }

    let userinfo_json: serde_json::Value = match userinfo_resp.json().await {
        Ok(v) => v,
        Err(_) => {
            let mut resp = api_err(
                &rt,
                StatusCode::BAD_GATEWAY,
                "oauth_userinfo_invalid",
                ErrorClass::UpstreamError,
                "OAuth userinfo returned invalid JSON",
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
    };

    let profile = match provider.kind {
        ExternalOAuthKind::Google | ExternalOAuthKind::Oidc => {
            let Some(sub) = json_string_or_int(userinfo_json.get("sub")) else {
                let mut resp = api_err(
                    &rt,
                    StatusCode::BAD_GATEWAY,
                    "oauth_missing_sub",
                    ErrorClass::UpstreamError,
                    "OIDC/Google userinfo missing 'sub' claim",
                );
                append_set_cookie(&mut resp, &clear_state_cookie);
                return resp;
            };
            let email = json_string_or_int(userinfo_json.get("email"));
            let email_verified = userinfo_json
                .get("email_verified")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            let login = json_string_or_int(userinfo_json.get("preferred_username"))
                .or_else(|| json_string_or_int(userinfo_json.get("nickname")));
            let display_name = json_string_or_int(userinfo_json.get("name"));
            let avatar_url = json_string_or_int(userinfo_json.get("picture"));
            NormalizedOAuthProfile {
                sub,
                email,
                email_verified,
                login,
                display_name,
                avatar_url,
            }
        }
        ExternalOAuthKind::Github => {
            let Some(sub) = json_string_or_int(userinfo_json.get("id")) else {
                let mut resp = api_err(
                    &rt,
                    StatusCode::BAD_GATEWAY,
                    "oauth_missing_sub",
                    ErrorClass::UpstreamError,
                    "GitHub userinfo missing 'id' field",
                );
                append_set_cookie(&mut resp, &clear_state_cookie);
                return resp;
            };
            let login = json_string_or_int(userinfo_json.get("login"));
            let display_name =
                json_string_or_int(userinfo_json.get("name")).or_else(|| login.clone());
            let avatar_url = json_string_or_int(userinfo_json.get("avatar_url"));
            let mut email = json_string_or_int(userinfo_json.get("email"));
            let mut email_verified = email.is_some();

            // GitHub `/user/emails` fallback when public profile email is hidden.
            if email.is_none() {
                let emails_url = format!("{}/emails", userinfo_url.trim_end_matches('/'));
                if let Ok(emails_resp) = http_client
                    .get(&emails_url)
                    .header(header::ACCEPT, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                    .send()
                    .await
                    && emails_resp.status().is_success()
                    && let Ok(serde_json::Value::Array(items)) =
                        emails_resp.json::<serde_json::Value>().await
                {
                    let pick = items
                        .iter()
                        .find(|item| {
                            item.get("primary").and_then(serde_json::Value::as_bool) == Some(true)
                                && item.get("verified").and_then(serde_json::Value::as_bool)
                                    == Some(true)
                        })
                        .or_else(|| {
                            items.iter().find(|item| {
                                item.get("verified").and_then(serde_json::Value::as_bool)
                                    == Some(true)
                            })
                        });
                    if let Some(found) = pick
                        && let Some(em) = json_string_or_int(found.get("email"))
                    {
                        email = Some(em);
                        email_verified = true;
                    }
                }
            }

            NormalizedOAuthProfile {
                sub,
                email,
                email_verified,
                login,
                display_name,
                avatar_url,
            }
        }
    };

    // 3. Link or provision user + Personal Workspace + Session
    let session_token = generate_prefixed_token("cardo_sid");
    let session_token_hash = hash_token_sha256_hex(&session_token);
    let ttl_hours = rt.config.identity.accounts.session_ttl_hours.max(1);
    let reg_mode = rt.config.identity.accounts.registration_mode;
    let ua = user_agent_header(&headers);
    let prov_id_db = provider.id.clone();
    let hash_db = session_token_hash.clone();
    let ua_db = ua.clone();

    let upsert_res = state
        .with_store(move |s| {
            Ok(s.upsert_oauth_user_and_session(OAuthUpsertParams {
                provider: &prov_id_db,
                provider_sub: &profile.sub,
                email: profile.email.as_deref(),
                email_verified: profile.email_verified,
                login: profile.login.as_deref(),
                display_name: profile.display_name.as_deref(),
                avatar_url: profile.avatar_url.as_deref(),
                registration_mode: reg_mode,
                session_token_hash: &hash_db,
                user_agent: ua_db.as_deref(),
                session_ttl_hours: ttl_hours,
            }))
        })
        .await;

    let (user, _ws_id, _sid) = match upsert_res {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(err)) => {
            let mut resp = map_tenant_store_error(&rt, err);
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
        Err(err) => {
            let mut resp = api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "oauth_upsert_failed",
                ErrorClass::Internal,
                err.to_string(),
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
    };

    let _ = state.refresh_tenant_routes().await;

    let summary = format!(
        "user '{}' authenticated via OAuth provider '{}'",
        user.username, provider.id
    );
    emit_gateway_pulse(
        &state,
        PulseParams {
            req_id: None,
            source: "auth".to_string(),
            endpoint_id: Some(format!("oauth:{}", provider.id)),
            kind: StreamKind::AuditEvent,
            severity: Severity::Ok,
            status: Some(StatusCode::FOUND.as_u16()),
            err_class: ErrorClass::None,
            ttft_ms: None,
            total_ms: None,
            bytes: None,
            summary: &summary,
        },
    );

    let dest = sanitize_relative_redirect(Some(&consumed_state.redirect_to));
    let mut resp = redirect_302(&dest);
    let session_cookie = build_session_cookie_header(
        &rt,
        &headers,
        &session_token,
        ttl_hours.saturating_mul(3600),
    );
    append_set_cookie(&mut resp, &session_cookie);
    append_set_cookie(&mut resp, &clear_state_cookie);
    resp
}
