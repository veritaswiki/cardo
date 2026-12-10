use super::validation::{user_agent_header, validate_optional_email, validate_username};
use super::{build_auth_session_state, map_tenant_store_error};
use crate::http_util::{
    PulseParams, api_err, append_set_cookie, build_session_cookie_header, emit_gateway_pulse,
    read_body_bounded,
};
use crate::state::KernelState;
use crate::store::{RegisterUserParams, SessionAuthRecord};
use axum::Json;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use cardo_core::crypto::{generate_prefixed_token, hash_password_argon2id, hash_token_sha256_hex};
use cardo_core::model::{ApiEnvelope, ErrorClass, Severity, StreamKind};
use chrono::{Duration as ChronoDuration, Utc};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Deserialize)]
struct RegisterBody {
    username: String,
    password: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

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

    let username_db = username.clone();
    let email_db = email.clone();
    let display_db = display_name.clone();
    let token_hash_db = session_token_hash.clone();
    let ua_db = ua.clone();

    let reg_res = state
        .with_store(move |s| {
            Ok(s.register_operator_user(RegisterUserParams {
                username: &username_db,
                email: email_db.as_deref(),
                display_name: &display_db,
                password_hash: &password_hash,
                registration_mode: reg_mode,
                session_token_hash: &token_hash_db,
                user_agent: ua_db.as_deref(),
                session_ttl_hours: ttl_hours,
            }))
        })
        .await;

    let (user, session_id) = match reg_res {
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

    let now = Utc::now();
    let sess_rec = SessionAuthRecord {
        session_id,
        user,
        expires_at: now + ChronoDuration::hours(ttl_hours as i64),
        last_seen_at: now,
    };
    let payload = build_auth_session_state(&state, &rt, Some(&sess_rec), false).await;

    let summary = format!("registered operator '{username}'");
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
