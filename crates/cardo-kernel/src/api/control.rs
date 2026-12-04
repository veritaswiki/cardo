//! Declarative Control Plane endpoints (`/api/control/{plan,apply,rollback}`) and
//! Streamable HTTP Control MCP (`/cardo/mcp`) with 100% `vault_ref` error redaction.

use crate::http_util::{
    PulseParams, api_err, emit_gateway_pulse, jsonrpc_err, read_body_bounded, require_caller_auth,
    scrub_text,
};
use crate::state::{KernelState, RollbackError, RuntimeState};
use axum::Json;
use axum::extract::{Request, State};
use axum::http::header::HeaderValue;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use cardo_core::config::normalize_route_path;
use cardo_core::model::{ApiEnvelope, ErrorClass, LogQuery, Severity, StreamKind};
use cardo_core::module::{ApplyReceipt, ControlMcpCall, PlanReceipt, RollbackReceipt};
use cardo_core::redact::redact_json_value;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Deserialize)]
struct PlanRequest {
    yaml: String,
}

#[derive(Debug, Deserialize)]
struct ApplyRequest {
    plan_id: String,
}

pub(super) async fn api_control_plan_handler(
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

pub(super) async fn api_control_apply_handler(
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

pub(super) async fn api_control_rollback_handler(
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

pub(super) async fn handle_control_mcp(
    state: Arc<KernelState>,
    rt: Arc<RuntimeState>,
    req: Request,
) -> Response {
    let started = Instant::now();
    let req_id = uuid::Uuid::new_v4().simple().to_string();
    let path = normalize_route_path(req.uri().path());

    if req.method() != Method::POST {
        let mut resp = api_err(
            &rt,
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            ErrorClass::PolicyBlocked,
            "Control MCP requires POST JSON-RPC 2.0",
        );
        resp.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return resp;
    }

    let caller =
        match require_caller_auth(&state, &rt, req.method(), &path, req.headers(), None).await {
            Ok(c) => c,
            Err(resp) => return resp,
        };
    let principal = caller.principal.clone();

    let _stream_guard = state.acquire_stream_guard();
    let (parts, body) = req.into_parts();
    let raw_body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(_) => {
            return jsonrpc_err(
                &rt,
                StatusCode::PAYLOAD_TOO_LARGE,
                None,
                -32600,
                ErrorClass::PolicyBlocked,
                "request body exceeds limit",
                None,
            );
        }
    };

    let rpc: serde_json::Value = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return jsonrpc_err(
                &rt,
                StatusCode::BAD_REQUEST,
                None,
                -32700,
                ErrorClass::PolicyBlocked,
                "parse error: invalid JSON-RPC payload",
                None,
            );
        }
    };

    let jsonrpc_id = rpc.get("id").cloned();
    let method_name = rpc
        .get("method")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let params = rpc
        .get("params")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let (tool_name, arguments) = if method_name == "tools/call" {
        let tn = params
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(String::from);
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        (tn, args)
    } else {
        (None, params)
    };

    // Enforce RBAC for mutating Control MCP tools when called by a Viewer / non-manager user session.
    if method_name == "tools/call"
        && matches!(
            tool_name.as_deref(),
            Some("cardo_plan_config" | "cardo_apply_plan" | "cardo_rollback")
        )
        && !caller.can_mutate_control_plane()
    {
        return jsonrpc_err(
            &rt,
            StatusCode::FORBIDDEN,
            jsonrpc_id,
            -32003,
            ErrorClass::AuthDenied,
            "insufficient role to execute mutating Control MCP tools",
            None,
        );
    }

    // Route `cardo_rollback` through the single canonical `KernelState::rollback_config` path.
    if method_name == "tools/call" && tool_name.as_deref() == Some("cardo_rollback") {
        let (ok, err_class, resp) = match state.rollback_config("/cardo/mcp").await {
            Ok(receipt) => {
                let _ = state.collect_snapshots_once().await;
                let mut structured =
                    serde_json::to_value(&receipt).unwrap_or(serde_json::Value::Null);
                rt.modules.vault_ref().redact_json(&mut structured);
                let text =
                    serde_json::to_string_pretty(&structured).unwrap_or_else(|_| "{}".to_string());
                let mut payload = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": jsonrpc_id.clone().unwrap_or(serde_json::Value::Null),
                    "result": {
                        "content": [{ "type": "text", "text": text }],
                        "structuredContent": structured,
                        "isError": false,
                    }
                });
                redact_json_value(&mut payload);
                (
                    true,
                    ErrorClass::None,
                    (StatusCode::OK, Json(payload)).into_response(),
                )
            }
            Err(RollbackError::PolicyBlocked(msg)) => (
                false,
                ErrorClass::PolicyBlocked,
                jsonrpc_err(
                    &rt,
                    StatusCode::OK,
                    jsonrpc_id,
                    -32003,
                    ErrorClass::PolicyBlocked,
                    msg,
                    None,
                ),
            ),
            Err(RollbackError::Unavailable(msg) | RollbackError::SelfCheckFailed(msg)) => (
                false,
                ErrorClass::ConfigInvalid,
                jsonrpc_err(
                    &rt,
                    StatusCode::OK,
                    jsonrpc_id,
                    -32002,
                    ErrorClass::ConfigInvalid,
                    msg,
                    None,
                ),
            ),
            Err(RollbackError::Internal(msg)) => (
                false,
                ErrorClass::Internal,
                jsonrpc_err(
                    &rt,
                    StatusCode::OK,
                    jsonrpc_id,
                    -32603,
                    ErrorClass::Internal,
                    msg,
                    None,
                ),
            ),
        };
        let summary = format!("POST {path} method={method_name} tool=cardo_rollback ok={ok}");
        emit_gateway_pulse(
            &state,
            PulseParams {
                req_id: Some(req_id),
                source: "control_mcp".to_string(),
                endpoint_id: Some("cardo_rollback".to_string()),
                kind: StreamKind::AuditEvent,
                severity: if ok { Severity::Ok } else { Severity::Warn },
                status: Some(StatusCode::OK.as_u16()),
                err_class,
                ttft_ms: None,
                total_ms: Some(started.elapsed().as_millis() as u64),
                bytes: None,
                summary: &summary,
            },
        );
        return resp;
    }

    let call = ControlMcpCall {
        jsonrpc_id: jsonrpc_id.clone(),
        method: method_name.clone(),
        tool_name: tool_name.clone(),
        arguments: arguments.clone(),
        principal,
    };

    let log_query_opt =
        if method_name == "tools/call" && tool_name.as_deref() == Some("cardo_logs_query") {
            Some(parse_control_mcp_log_query(&arguments))
        } else if matches!(
            method_name.as_str(),
            "initialize" | "ping" | "notifications/initialized" | "tools/list"
        ) {
            None
        } else {
            Some(LogQuery {
                limit: 100,
                ..LogQuery::default()
            })
        };

    let ctx = state.build_runtime_context_for_logs(log_query_opt).await;
    let mut result = match rt.modules.control_mcp().handle_call(&call, &ctx).await {
        Ok(res) => {
            rt.modules.registry().control_mcp.record_success();
            res
        }
        Err(err) => {
            let _ = rt
                .modules
                .registry()
                .control_mcp
                .record_failure_and_maybe_trip();
            let clean = scrub_text(&rt, &err.to_string());
            let summary = format!("control_mcp error: {clean}");
            emit_gateway_pulse(
                &state,
                PulseParams {
                    req_id: Some(req_id),
                    source: "control_mcp".to_string(),
                    endpoint_id: tool_name,
                    kind: StreamKind::AuditEvent,
                    severity: Severity::Critical,
                    status: Some(StatusCode::INTERNAL_SERVER_ERROR.as_u16()),
                    err_class: ErrorClass::Internal,
                    ttft_ms: None,
                    total_ms: Some(started.elapsed().as_millis() as u64),
                    bytes: None,
                    summary: &summary,
                },
            );
            return jsonrpc_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                jsonrpc_id,
                -32603,
                ErrorClass::Internal,
                clean,
                None,
            );
        }
    };

    if let Some(new_cfg) = result.mutated_config.take() {
        let action = tool_name.as_deref().unwrap_or("control_mcp_mutate");
        let applied_plan_id = if action == "cardo_apply_plan" {
            arguments.get("plan_id").and_then(serde_json::Value::as_str)
        } else {
            None
        };
        match state
            .apply_new_config(
                new_cfg,
                action,
                applied_plan_id,
                Some(&rt.config_sha256),
                &format!("config mutation via Control MCP tool '{action}'"),
            )
            .await
        {
            Ok((old_sha, new_sha, backup_path)) => {
                if let Some(structured) = result
                    .payload
                    .get_mut("result")
                    .and_then(|r| r.get_mut("structuredContent"))
                    .and_then(|s| s.as_object_mut())
                {
                    if let Some(bp) = backup_path {
                        structured.insert("backup_path".to_string(), serde_json::Value::String(bp));
                    }
                    structured.insert("old_sha256".to_string(), serde_json::Value::String(old_sha));
                    structured.insert("new_sha256".to_string(), serde_json::Value::String(new_sha));
                    if let Ok(pretty) = serde_json::to_string_pretty(&structured)
                        && let Some(text_node) =
                            result.payload.pointer_mut("/result/content/0/text")
                    {
                        *text_node = serde_json::Value::String(pretty);
                    }
                }
                let _ = state.collect_snapshots_once().await;
            }
            Err(err) => {
                let clean = scrub_text(&rt, &err.to_string());
                let summary = format!("control_mcp self-check failed (auto-rolled back): {clean}");
                emit_gateway_pulse(
                    &state,
                    PulseParams {
                        req_id: Some(req_id),
                        source: "control_mcp".to_string(),
                        endpoint_id: tool_name,
                        kind: StreamKind::AuditEvent,
                        severity: Severity::Critical,
                        status: Some(StatusCode::UNPROCESSABLE_ENTITY.as_u16()),
                        err_class: ErrorClass::ConfigInvalid,
                        ttft_ms: None,
                        total_ms: Some(started.elapsed().as_millis() as u64),
                        bytes: None,
                        summary: &summary,
                    },
                );
                return jsonrpc_err(
                    &rt,
                    StatusCode::OK,
                    jsonrpc_id,
                    -32001,
                    ErrorClass::ConfigInvalid,
                    format!("config self-check failed; automatically rolled back: {clean}"),
                    Some(serde_json::json!({ "rolled_back_on_error": true })),
                );
            }
        }
    }

    rt.modules.vault_ref().redact_json(&mut result.payload);
    redact_json_value(&mut result.payload);
    let encoded = serde_json::to_vec(&result.payload).unwrap_or_default();

    let summary = format!(
        "POST {path} method={method_name} tool={} ok={}",
        tool_name.as_deref().unwrap_or("-"),
        result.ok
    );
    emit_gateway_pulse(
        &state,
        PulseParams {
            req_id: Some(req_id),
            source: "control_mcp".to_string(),
            endpoint_id: tool_name,
            kind: StreamKind::AuditEvent,
            severity: if result.ok {
                Severity::Ok
            } else {
                Severity::Warn
            },
            status: Some(StatusCode::OK.as_u16()),
            err_class: result.err_class,
            ttft_ms: None,
            total_ms: Some(started.elapsed().as_millis() as u64),
            bytes: Some(encoded.len() as u64),
            summary: &summary,
        },
    );

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        encoded,
    )
        .into_response()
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
