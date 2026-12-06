//! Scoped workspace API tokens and per-workspace resource document HTTP handlers.

use super::{CreateTokenBody, require_workspace_member};
use crate::api::auth::map_tenant_store_error;
use crate::http_util::{PulseParams, api_err, emit_workspace_pulse, read_body_bounded};
use crate::state::KernelState;
use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use cardo_core::model::{
    ApiEnvelope, ApiTokenCreated, ApiTokenView, ErrorClass, Severity, StreamKind,
    WorkspaceResourcesDoc, validate_workspace_resources,
};
use std::sync::Arc;

/// `GET /api/workspaces/{id}/tokens`
pub(in crate::api) async fn api_workspace_tokens_list_handler(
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
pub(in crate::api) async fn api_workspace_tokens_create_handler(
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
pub(in crate::api) async fn api_workspace_tokens_delete_handler(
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
pub(in crate::api) async fn api_workspace_resources_get_handler(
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
pub(in crate::api) async fn api_workspace_resources_put_handler(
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
