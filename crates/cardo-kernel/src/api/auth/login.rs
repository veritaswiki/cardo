use super::{LoginBody, build_auth_session_state, map_tenant_store_error, user_agent_header};
use crate::http_util::{
    PulseParams, api_err, append_set_cookie, build_clear_session_cookie_header,
    build_session_cookie_header, emit_gateway_pulse, extract_session_token, read_body_bounded,
    require_user_session,
};
use crate::state::KernelState;
use crate::store::SessionAuthRecord;
use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::header::HeaderValue;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use cardo_core::crypto::{
    generate_prefixed_token, hash_token_sha256_hex, verify_password_argon2id,
};
use cardo_core::model::{ApiEnvelope, ErrorClass, Severity, StreamKind, UserSessionView};
use chrono::{Duration as ChronoDuration, Utc};
use std::sync::Arc;

const MAX_LOGIN_IDENTIFIER_BYTES: usize = 256;
const MAX_LOGIN_PASSWORD_BYTES: usize = 1024;

pub(in crate::api) async fn api_auth_login_handler(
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
    if identifier.len() > MAX_LOGIN_IDENTIFIER_BYTES
        || parsed.password.len() > MAX_LOGIN_PASSWORD_BYTES
    {
        return api_err(
            &rt,
            StatusCode::BAD_REQUEST,
            "invalid_login_request",
            ErrorClass::ConfigInvalid,
            "username or password exceeds maximum length",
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
            Ok(s.create_user_session(&uid_db, &hash_db, ua_db.as_deref(), ttl_hours))
        })
        .await;

    let session_id = match created {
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

pub(in crate::api) async fn api_auth_logout_handler(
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

pub(in crate::api) async fn api_auth_sessions_list_handler(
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

pub(in crate::api) async fn api_auth_sessions_delete_handler(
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

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use cardo_core::config::CardoConfig;
    use reqwest::StatusCode;
    use serde_json::{Value, json};
    use tempfile::TempDir;

    #[tokio::test]
    async fn login_rejects_oversized_username_and_password() -> Result<()> {
        let tmp = TempDir::new()?;
        let mut cfg = CardoConfig::default();
        cfg.server.data_dir = tmp.path().join("data");
        cfg.identity.accounts.enabled = true;

        let (addr, _state, shutdown_tx) = crate::spawn_test_server(cfg, None, None).await?;
        let base_url = format!("http://{addr}");
        let client = reqwest::Client::new();

        let resp_long_user = client
            .post(format!("{base_url}/api/auth/login"))
            .json(&json!({
                "username": "a".repeat(257),
                "password": "Valid-Password-2026!",
            }))
            .send()
            .await?;
        assert_eq!(resp_long_user.status(), StatusCode::BAD_REQUEST);
        let body_long_user: Value = resp_long_user.json().await?;
        assert_eq!(
            body_long_user
                .pointer("/error/code")
                .and_then(Value::as_str),
            Some("invalid_login_request")
        );

        let resp_long_pass = client
            .post(format!("{base_url}/api/auth/login"))
            .json(&json!({
                "username": "alice",
                "password": "p".repeat(1025),
            }))
            .send()
            .await?;
        assert_eq!(resp_long_pass.status(), StatusCode::BAD_REQUEST);
        let body_long_pass: Value = resp_long_pass.json().await?;
        assert_eq!(
            body_long_pass
                .pointer("/error/code")
                .and_then(Value::as_str),
            Some("invalid_login_request")
        );

        let _ = shutdown_tx.send(());
        Ok(())
    }

    #[tokio::test]
    async fn login_does_not_enumerate_disabled_account_before_password_check() -> Result<()> {
        let tmp = TempDir::new()?;
        let data_dir = tmp.path().join("data");
        let mut cfg = CardoConfig::default();
        cfg.server.data_dir = data_dir.clone();
        cfg.identity.accounts.enabled = true;

        let (addr, _state, shutdown_tx) = crate::spawn_test_server(cfg, None, None).await?;
        let base_url = format!("http://{addr}");
        let client = reqwest::Client::new();

        let register_resp = client
            .post(format!("{base_url}/api/auth/register"))
            .json(&json!({
                "username": "alice",
                "email": "alice@example.com",
                "password": "Strong-Test-Password-2026!",
                "display_name": "Alice Test"
            }))
            .send()
            .await?;
        assert_eq!(register_resp.status(), StatusCode::CREATED);

        let db_path = data_dir.join("cardo.db");
        tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = rusqlite::Connection::open(db_path)?;
            conn.execute("UPDATE users SET disabled = 1 WHERE username = 'alice'", [])?;
            Ok(())
        })
        .await??;

        let wrong_pw_resp = client
            .post(format!("{base_url}/api/auth/login"))
            .json(&json!({
                "username": "alice",
                "password": "Wrong-Test-Password-2026!",
            }))
            .send()
            .await?;
        assert_eq!(wrong_pw_resp.status(), StatusCode::UNAUTHORIZED);
        let wrong_pw_body: Value = wrong_pw_resp.json().await?;
        assert_eq!(
            wrong_pw_body.pointer("/error/code").and_then(Value::as_str),
            Some("invalid_credentials")
        );

        let right_pw_resp = client
            .post(format!("{base_url}/api/auth/login"))
            .json(&json!({
                "username": "alice",
                "password": "Strong-Test-Password-2026!",
            }))
            .send()
            .await?;
        assert_eq!(right_pw_resp.status(), StatusCode::FORBIDDEN);
        let right_pw_body: Value = right_pw_resp.json().await?;
        assert_eq!(
            right_pw_body.pointer("/error/code").and_then(Value::as_str),
            Some("account_disabled")
        );

        let _ = shutdown_tx.send(());
        Ok(())
    }
}
