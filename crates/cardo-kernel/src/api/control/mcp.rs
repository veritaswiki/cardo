use super::parse_control_mcp_log_query;
use crate::http_util::{
    CallerContext, CallerKind, PulseParams, api_err, emit_gateway_pulse, jsonrpc_err,
    read_body_bounded, require_caller_auth, scrub_text,
};
use crate::state::{KernelState, RollbackError, RuntimeState};
use axum::Json;
use axum::extract::Request;
use axum::http::header::HeaderValue;
use axum::http::{Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use cardo_core::config::normalize_route_path;
use cardo_core::model::{ErrorClass, LogQuery, Severity, StreamKind};
use cardo_core::module::ControlMcpCall;
use cardo_core::redact::redact_json_value;
use std::sync::Arc;
use std::time::Instant;

fn is_authorized_for_control_mcp(
    caller: &CallerContext,
    method_name: &str,
    tool_name: Option<&str>,
) -> bool {
    if method_name == "tools/call" {
        match tool_name {
            Some("cardo_apply_plan" | "cardo_rollback") => caller.can_apply_control_plane(),
            Some("cardo_plan_config") => caller.can_plan_control_plane(),
            Some("cardo_logs_query" | "cardo_diagnose_pulse") => {
                caller.can_read_control_plane()
                    || matches!(
                        &caller.kind,
                        CallerKind::ApiToken { token } if token.has_scope("logs:read")
                    )
            }
            _ => caller.can_read_control_plane(),
        }
    } else {
        caller.can_read_control_plane()
    }
}

pub(in crate::api) async fn handle_control_mcp(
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
        let Some(tn) = params
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return jsonrpc_err(
                &rt,
                StatusCode::BAD_REQUEST,
                jsonrpc_id,
                -32602,
                ErrorClass::ConfigInvalid,
                "missing required string parameter 'name'",
                None,
            );
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        (Some(tn), args)
    } else {
        (None, params)
    };

    if !is_authorized_for_control_mcp(&caller, &method_name, tool_name.as_deref()) {
        return jsonrpc_err(
            &rt,
            StatusCode::FORBIDDEN,
            jsonrpc_id,
            -32003,
            ErrorClass::AuthDenied,
            "insufficient scope to execute Control MCP operation",
            None,
        );
    }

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
