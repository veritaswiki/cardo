use crate::api::auth::map_tenant_store_error;
use crate::http_util::{
    CallerKind, PulseParams, api_err, emit_gateway_pulse, read_body_bounded, require_caller_auth,
};
use crate::state::KernelState;
use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use cardo_core::model::{
    ApiEnvelope, ApiTokenCreated, ApiTokenView, ErrorClass, Severity, StreamKind,
};
use serde::Deserialize;
use std::sync::Arc;

const MAX_TOKEN_NAME_BYTES: usize = 128;
const MAX_TOKEN_SCOPES: usize = 32;
const MAX_TOKEN_ALLOWED_ROUTES: usize = 64;

#[derive(Debug, Deserialize)]
struct CreateTokenBody {
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    allowed_routes: Vec<String>,
    #[serde(default)]
    expires_in_days: Option<u32>,
}

pub(in crate::api) async fn api_tokens_list_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let caller =
        match require_caller_auth(&state, &rt, &Method::GET, "/api/tokens", &headers, None).await {
            Ok(c) => c,
            Err(resp) => return resp,
        };

    let list_res = match caller.kind {
        CallerKind::Operator { user, .. } => {
            let uid = user.id;
            state
                .with_store(move |s| s.list_operator_tokens(&uid))
                .await
        }
        CallerKind::LegacyAdmin | CallerKind::OpenDev => {
            state.with_store(|s| s.list_all_operator_tokens()).await
        }
        CallerKind::ApiToken { .. } => {
            return api_err(
                &rt,
                StatusCode::FORBIDDEN,
                "forbidden",
                ErrorClass::AuthDenied,
                "operator session required to list API tokens",
            );
        }
    };

    match list_res {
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

pub(in crate::api) async fn api_tokens_create_handler(
    State(state): State<Arc<KernelState>>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    let caller = match require_caller_auth(
        &state,
        &rt,
        &Method::POST,
        "/api/tokens",
        &parts.headers,
        None,
    )
    .await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let (user_id, actor_name) = match caller.kind {
        CallerKind::Operator { user, .. } => (user.id, user.username),
        _ => {
            return api_err(
                &rt,
                StatusCode::FORBIDDEN,
                "operator_session_required",
                ErrorClass::AuthDenied,
                "authenticated operator session required to mint API tokens",
            );
        }
    };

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

    if parsed.name.trim().is_empty()
        || parsed.name.len() > MAX_TOKEN_NAME_BYTES
        || parsed.scopes.len() > MAX_TOKEN_SCOPES
        || parsed.allowed_routes.len() > MAX_TOKEN_ALLOWED_ROUTES
    {
        return api_err(
            &rt,
            StatusCode::BAD_REQUEST,
            "invalid_token_request",
            ErrorClass::ConfigInvalid,
            "token name, scopes, or allowed_routes exceeds bounds",
        );
    }

    let uid_db = user_id.clone();
    let res = state
        .with_store(move |s| {
            Ok(s.create_operator_token(
                &uid_db,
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

    if let Err(err) = state.refresh_operator_tokens().await {
        let summary = format!(
            "failed to refresh operator token table after minting PAT '{}': {err}",
            created.token.id
        );
        emit_gateway_pulse(
            &state,
            PulseParams {
                req_id: None,
                source: "tokens".to_string(),
                endpoint_id: Some(created.token.id.clone()),
                kind: StreamKind::AuditEvent,
                severity: Severity::Critical,
                status: Some(StatusCode::INTERNAL_SERVER_ERROR.as_u16()),
                err_class: ErrorClass::Internal,
                ttft_ms: None,
                total_ms: None,
                bytes: None,
                summary: &summary,
            },
        );
        return api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "token_refresh_failed",
            ErrorClass::Internal,
            err.to_string(),
        );
    }

    let summary = format!(
        "operator '{}' minted scoped PAT '{}' ({})",
        actor_name, created.token.name, created.token.prefix
    );
    emit_gateway_pulse(
        &state,
        PulseParams {
            req_id: None,
            source: "tokens".to_string(),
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

pub(in crate::api) async fn api_tokens_delete_handler(
    State(state): State<Arc<KernelState>>,
    Path(token_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let caller = match require_caller_auth(
        &state,
        &rt,
        &Method::DELETE,
        "/api/tokens",
        &headers,
        None,
    )
    .await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let (owner_filter, actor_name) = match caller.kind {
        CallerKind::Operator { user, .. } => {
            let filter = if user.is_superadmin {
                None
            } else {
                Some(user.id)
            };
            (filter, user.username)
        }
        CallerKind::LegacyAdmin | CallerKind::OpenDev => (None, "admin".to_string()),
        CallerKind::ApiToken { .. } => {
            return api_err(
                &rt,
                StatusCode::FORBIDDEN,
                "forbidden",
                ErrorClass::AuthDenied,
                "operator session required to revoke API tokens",
            );
        }
    };

    let tid_db = token_id.clone();
    match state
        .with_store(move |s| s.revoke_operator_token(&tid_db, owner_filter.as_deref()))
        .await
    {
        Ok(true) => {
            if let Err(err) = state.refresh_operator_tokens().await {
                let summary = format!(
                    "failed to refresh operator token table after revoking PAT '{token_id}': {err}"
                );
                emit_gateway_pulse(
                    &state,
                    PulseParams {
                        req_id: None,
                        source: "tokens".to_string(),
                        endpoint_id: Some(token_id),
                        kind: StreamKind::AuditEvent,
                        severity: Severity::Critical,
                        status: Some(StatusCode::INTERNAL_SERVER_ERROR.as_u16()),
                        err_class: ErrorClass::Internal,
                        ttft_ms: None,
                        total_ms: None,
                        bytes: None,
                        summary: &summary,
                    },
                );
                return api_err(
                    &rt,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "token_refresh_failed",
                    ErrorClass::Internal,
                    err.to_string(),
                );
            }
            let summary = format!("operator '{}' revoked PAT '{token_id}'", actor_name);
            emit_gateway_pulse(
                &state,
                PulseParams {
                    req_id: None,
                    source: "tokens".to_string(),
                    endpoint_id: Some(token_id),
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
            Json(ApiEnvelope::ok(serde_json::json!({ "revoked": true }))).into_response()
        }
        Ok(false) => api_err(
            &rt,
            StatusCode::NOT_FOUND,
            "token_not_found",
            ErrorClass::None,
            "operator API token not found",
        ),
        Err(err) => api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "token_revoke_failed",
            ErrorClass::Internal,
            err.to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Context, Result};
    use cardo_core::config::CardoConfig;
    use reqwest::StatusCode;
    use serde_json::{Value, json};
    use tempfile::TempDir;

    fn extract_session_cookie(resp: &reqwest::Response) -> Option<String> {
        for val in resp.headers().get_all(reqwest::header::SET_COOKIE) {
            let Ok(raw) = val.to_str() else {
                continue;
            };
            let Some(first) = raw.split(';').next() else {
                continue;
            };
            if let Some(tok) = first.trim().strip_prefix("cardo_session=")
                && tok.starts_with("cardo_sid_")
            {
                return Some(tok.to_string());
            }
        }
        None
    }

    #[tokio::test]
    async fn create_token_rejects_out_of_bounds_fields() -> Result<()> {
        let tmp = TempDir::new()?;
        let mut cfg = CardoConfig::default();
        cfg.server.data_dir = tmp.path().join("data");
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
        let session_token = extract_session_cookie(&register_resp)
            .context("missing cardo_session cookie on register")?;

        let oversized_name_resp = client
            .post(format!("{base_url}/api/tokens"))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {session_token}"),
            )
            .json(&json!({
                "name": "n".repeat(129),
                "scopes": ["logs:read"],
            }))
            .send()
            .await?;
        assert_eq!(oversized_name_resp.status(), StatusCode::BAD_REQUEST);
        let oversized_name_body: Value = oversized_name_resp.json().await?;
        assert_eq!(
            oversized_name_body
                .pointer("/error/code")
                .and_then(Value::as_str),
            Some("invalid_token_request")
        );

        let empty_name_resp = client
            .post(format!("{base_url}/api/tokens"))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {session_token}"),
            )
            .json(&json!({
                "name": "   ",
                "scopes": ["logs:read"],
            }))
            .send()
            .await?;
        assert_eq!(empty_name_resp.status(), StatusCode::BAD_REQUEST);
        let empty_name_body: Value = empty_name_resp.json().await?;
        assert_eq!(
            empty_name_body
                .pointer("/error/code")
                .and_then(Value::as_str),
            Some("invalid_token_request")
        );

        let too_many_scopes: Vec<&str> = vec!["logs:read"; 33];
        let scopes_resp = client
            .post(format!("{base_url}/api/tokens"))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {session_token}"),
            )
            .json(&json!({
                "name": "too-many-scopes",
                "scopes": too_many_scopes,
            }))
            .send()
            .await?;
        assert_eq!(scopes_resp.status(), StatusCode::BAD_REQUEST);
        let scopes_body: Value = scopes_resp.json().await?;
        assert_eq!(
            scopes_body.pointer("/error/code").and_then(Value::as_str),
            Some("invalid_token_request")
        );

        let too_many_routes: Vec<&str> = vec!["/v1/models"; 65];
        let routes_resp = client
            .post(format!("{base_url}/api/tokens"))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {session_token}"),
            )
            .json(&json!({
                "name": "too-many-routes",
                "scopes": ["logs:read"],
                "allowed_routes": too_many_routes,
            }))
            .send()
            .await?;
        assert_eq!(routes_resp.status(), StatusCode::BAD_REQUEST);
        let routes_body: Value = routes_resp.json().await?;
        assert_eq!(
            routes_body.pointer("/error/code").and_then(Value::as_str),
            Some("invalid_token_request")
        );

        let _ = shutdown_tx.send(());
        Ok(())
    }
}
