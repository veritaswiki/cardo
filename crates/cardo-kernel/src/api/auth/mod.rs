mod login;
mod oauth;
mod register;
mod validation;

#[cfg(test)]
mod tests;

pub(in crate::api) use login::{
    api_auth_login_handler, api_auth_logout_handler, api_auth_sessions_delete_handler,
    api_auth_sessions_list_handler,
};
pub(in crate::api) use oauth::{api_auth_oauth_callback_handler, api_auth_oauth_start_handler};
pub(in crate::api) use register::api_auth_register_handler;

use validation::{
    find_oauth_provider, json_string_or_int, redirect_302, sanitize_relative_redirect,
    user_agent_header,
};

use crate::http_util::{
    api_err, build_resource_uri, extract_session_token, has_admin_auth_configured,
    headers_to_btreemap, resolve_optional_user_session,
};
use crate::state::{KernelState, RuntimeState};
use crate::store::{SessionAuthRecord, TenantStoreError};
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use cardo_core::config::AuthSchemeRequirement;
use cardo_core::model::{ApiEnvelope, AuthSessionState, ErrorClass, PublicOAuthProviderView};
use cardo_core::module::AuthRequest;
use serde::Deserialize;
use std::sync::Arc;

#[derive(Deserialize)]
struct LoginBody {
    #[serde(alias = "identifier")]
    username: String,
    password: String,
}

struct NormalizedOAuthProfile {
    sub: String,
    email: Option<String>,
    email_verified: bool,
    login: Option<String>,
    display_name: Option<String>,
    avatar_url: Option<String>,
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
        let providers = state
            .with_store(move |s| s.list_user_providers(&uid, has_pw))
            .await
            .unwrap_or_default();

        return AuthSessionState {
            authenticated: true,
            auth_required,
            setup_required: false,
            registration_mode: accounts_cfg.registration_mode,
            legacy_admin_mode: false,
            user: Some(sess.user.to_view(providers)),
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
