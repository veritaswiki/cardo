//! Declarative Control Plane endpoints (`/api/control/{plan,apply,rollback}`) and
//! Streamable HTTP Control MCP (`/cardo/mcp`) with 100% `vault_ref` error redaction.

mod mcp;
pub(in crate::api) use mcp::handle_control_mcp;

use crate::http_util::{
    PulseParams, api_err, emit_gateway_pulse, read_body_bounded, require_caller_auth, scrub_text,
};
use crate::state::{KernelState, RollbackError};
use axum::Json;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use cardo_core::model::{ApiEnvelope, ErrorClass, LogQuery, Severity, StreamKind};
use cardo_core::module::{ApplyReceipt, PlanReceipt, RollbackReceipt};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
struct PlanRequest {
    yaml: String,
}

#[derive(Debug, Deserialize)]
struct ApplyRequest {
    plan_id: String,
}

pub(in crate::api) async fn api_control_plan_handler(
    State(state): State<Arc<KernelState>>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    let caller = match require_caller_auth(
        &state,
        &rt,
        &Method::POST,
        "/api/control/plan",
        &parts.headers,
        Some("control:plan"),
    )
    .await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if !caller.can_mutate_control_plane() {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "forbidden",
            ErrorClass::AuthDenied,
            "viewer role cannot create configuration plans",
        );
    }

    let raw_body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: PlanRequest = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_plan_request",
                ErrorClass::ConfigInvalid,
                "expected JSON body with 'yaml' field",
            );
        }
    };

    match rt
        .modules
        .control_mcp()
        .plan_config(&rt.config, &req.yaml)
        .await
    {
        Ok(receipt) => Json(ApiEnvelope::<PlanReceipt>::ok(receipt)).into_response(),
        Err(err) => api_err(
            &rt,
            StatusCode::BAD_REQUEST,
            "plan_failed",
            ErrorClass::ConfigInvalid,
            err.to_string(),
        ),
    }
}

pub(in crate::api) async fn api_control_apply_handler(
    State(state): State<Arc<KernelState>>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    let caller = match require_caller_auth(
        &state,
        &rt,
        &Method::POST,
        "/api/control/apply",
        &parts.headers,
        Some("control:apply"),
    )
    .await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if !caller.can_mutate_control_plane() {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "forbidden",
            ErrorClass::AuthDenied,
            "insufficient privileges to apply configuration plans",
        );
    }

    let raw_body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: ApplyRequest = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_apply_request",
                ErrorClass::ConfigInvalid,
                "expected JSON body with 'plan_id' field",
            );
        }
    };

    let (mut receipt, new_cfg) = match rt
        .modules
        .control_mcp()
        .apply_plan(&req.plan_id, &rt.config)
        .await
    {
        Ok(pair) => pair,
        Err(err) => {
            let (status, err_class) = if !rt.config.control_mcp.allow_apply {
                (StatusCode::FORBIDDEN, ErrorClass::PolicyBlocked)
            } else {
                (StatusCode::BAD_REQUEST, ErrorClass::ConfigInvalid)
            };
            return api_err(
                &rt,
                status,
                "apply_plan_rejected",
                err_class,
                err.to_string(),
            );
        }
    };

    match state
        .apply_new_config(
            new_cfg,
            "apply_plan",
            Some(&req.plan_id),
            Some(&receipt.old_sha256),
            "applied declarative config plan via /api/control/apply",
        )
        .await
    {
        Ok((old_sha, new_sha, backup_path)) => {
            receipt.old_sha256 = old_sha;
            receipt.new_sha256 = new_sha;
            receipt.backup_path = backup_path;
            receipt.rolled_back_on_error = false;
            let _ = state.collect_snapshots_once().await;
            Json(ApiEnvelope::<ApplyReceipt>::ok(receipt)).into_response()
        }
        Err(err) => {
            let clean_err = scrub_text(&rt, &err.to_string());
            let summary = format!(
                "apply_plan {} failed self-check (auto-rolled back): {clean_err}",
                req.plan_id
            );
            emit_gateway_pulse(
                &state,
                PulseParams {
                    req_id: None,
                    source: "control_plane".to_string(),
                    endpoint_id: Some(req.plan_id.clone()),
                    kind: StreamKind::AuditEvent,
                    severity: Severity::Critical,
                    status: Some(StatusCode::UNPROCESSABLE_ENTITY.as_u16()),
                    err_class: ErrorClass::ConfigInvalid,
                    ttft_ms: None,
                    total_ms: None,
                    bytes: None,
                    summary: &summary,
                },
            );
            receipt.backup_path = None;
            receipt.rolled_back_on_error = true;
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(ApiEnvelope::<ApplyReceipt> {
                    ok: false,
                    ts: Utc::now(),
                    data: Some(receipt),
                    error: Some(cardo_core::model::ApiError {
                        code: "apply_self_check_failed_rolled_back".to_string(),
                        err_class: ErrorClass::ConfigInvalid,
                        message: clean_err,
                    }),
                    warnings: vec!["previous RuntimeState preserved (auto-rollback)".to_string()],
                }),
            )
                .into_response()
        }
    }
}

pub(in crate::api) async fn api_control_rollback_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let caller = match require_caller_auth(
        &state,
        &rt,
        &Method::POST,
        "/api/control/rollback",
        &headers,
        Some("control:apply"),
    )
    .await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if !caller.can_mutate_control_plane() {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "forbidden",
            ErrorClass::AuthDenied,
            "insufficient privileges to rollback configuration",
        );
    }

    match state.rollback_config("/api/control/rollback").await {
        Ok(receipt) => {
            let _ = state.collect_snapshots_once().await;
            Json(ApiEnvelope::<RollbackReceipt>::ok(receipt)).into_response()
        }
        Err(RollbackError::PolicyBlocked(msg)) => api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "rollback_disabled",
            ErrorClass::PolicyBlocked,
            msg,
        ),
        Err(RollbackError::Unavailable(msg)) => api_err(
            &rt,
            StatusCode::CONFLICT,
            "rollback_unavailable",
            ErrorClass::ConfigInvalid,
            msg,
        ),
        Err(RollbackError::SelfCheckFailed(msg)) => api_err(
            &rt,
            StatusCode::UNPROCESSABLE_ENTITY,
            "rollback_self_check_failed",
            ErrorClass::ConfigInvalid,
            msg,
        ),
        Err(RollbackError::Internal(msg)) => api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "rollback_failed",
            ErrorClass::Internal,
            msg,
        ),
    }
}

fn parse_control_mcp_log_query(args: &serde_json::Value) -> LogQuery {
    let limit = args
        .get("limit")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(100)
        .clamp(1, 500) as usize;
    LogQuery {
        source: args
            .get("source")
            .and_then(serde_json::Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        node_id: args
            .get("node_id")
            .and_then(serde_json::Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        service: args
            .get("service")
            .and_then(serde_json::Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        kind: args
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| s.trim().parse::<StreamKind>().ok()),
        only_errors: args
            .get("only_errors")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        keyword: args
            .get("keyword")
            .and_then(serde_json::Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        since: args
            .get("since")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc)),
        limit,
        workspace_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_control_mcp_log_query_clamps_and_parses_edge_cases() {
        let q = parse_control_mcp_log_query(&serde_json::json!({
            "source": "ai_pipe",
            "only_errors": true,
            "limit": 999_999_999u64,
            "since": "not-a-timestamp"
        }));
        assert_eq!(q.source.as_deref(), Some("ai_pipe"));
        assert!(q.only_errors);
        assert!(q.since.is_none());
        assert!(q.limit <= 500);

        let empty = parse_control_mcp_log_query(&serde_json::json!({}));
        assert!(empty.source.is_none());
        assert!(!empty.only_errors);
    }
}
