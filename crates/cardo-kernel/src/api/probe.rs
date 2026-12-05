//! Edge Probe HMAC-SHA256 anti-replay heartbeat and redacted log batch ingest endpoints.

use crate::http_util::{
    PulseParams, api_err, emit_gateway_pulse, read_body_bounded, safe_utf8_prefix, scrub_text,
};
use crate::state::{KernelState, RuntimeState, resolve_secret_value};
use axum::Json;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use cardo_core::model::{
    ApiEnvelope, ErrorClass, ProbeHeartbeat, ProbeHeartbeatAck, ProbeLogBatch, ProbeLogsAck,
    Severity, StreamKind,
};
use chrono::Utc;
use std::sync::Arc;
use tracing::warn;

/// Hard upper bound on probe log records accepted in a single ingest batch.
pub const MAX_PROBE_LOG_BATCH_RECORDS: usize = 1_000;
/// Hard upper bound (in UTF-8 bytes) per probe log record message before scrubbing/persistence.
pub const MAX_PROBE_LOG_MESSAGE_BYTES: usize = 16 * 1024;

fn verify_probe_hmac_request(
    state: &KernelState,
    rt: &RuntimeState,
    headers: &HeaderMap,
    raw_body: &[u8],
) -> std::result::Result<String, Response> {
    let Some(ref secret_ref) = rt.config.identity.probe_hmac_secret else {
        return Err(api_err(
            rt,
            StatusCode::UNAUTHORIZED,
            "probe_auth_unconfigured",
            ErrorClass::AuthDenied,
            "probe HMAC secret is not configured",
        ));
    };

    let secret = match resolve_secret_value(rt, secret_ref) {
        Ok(s) => s,
        Err(_) => {
            return Err(api_err(
                rt,
                StatusCode::SERVICE_UNAVAILABLE,
                "probe_secret_unavailable",
                ErrorClass::AuthDenied,
                "probe HMAC secret reference unavailable",
            ));
        }
    };

    let node_id = headers
        .get("x-cardo-node")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or_else(|| {
            api_err(
                rt,
                StatusCode::UNAUTHORIZED,
                "missing_probe_node",
                ErrorClass::AuthDenied,
                "missing or invalid X-Cardo-Node header",
            )
        })?;

    let timestamp: i64 = headers
        .get("x-cardo-timestamp")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .ok_or_else(|| {
            api_err(
                rt,
                StatusCode::UNAUTHORIZED,
                "missing_probe_timestamp",
                ErrorClass::AuthDenied,
                "missing or invalid X-Cardo-Timestamp header",
            )
        })?;

    let signature = headers
        .get("x-cardo-signature")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            api_err(
                rt,
                StatusCode::UNAUTHORIZED,
                "missing_probe_signature",
                ErrorClass::AuthDenied,
                "missing X-Cardo-Signature header",
            )
        })?;

    let nonce = headers
        .get("x-cardo-nonce")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(node_id);

    let now_ts = Utc::now().timestamp();
    if let Err(err) = state.replay_guard.verify_and_record(
        secret.as_bytes(),
        timestamp,
        nonce,
        raw_body,
        signature,
        now_ts,
    ) {
        let clean_err = scrub_text(rt, &err.to_string());
        let summary = format!("probe HMAC rejected for '{node_id}': {clean_err}");
        emit_gateway_pulse(
            state,
            PulseParams {
                req_id: None,
                source: format!("probe:{node_id}"),
                endpoint_id: Some(format!("node:{node_id}")),
                kind: StreamKind::AuditEvent,
                severity: Severity::Warn,
                status: Some(StatusCode::UNAUTHORIZED.as_u16()),
                err_class: ErrorClass::AuthDenied,
                ttft_ms: None,
                total_ms: None,
                bytes: Some(raw_body.len() as u64),
                summary: &summary,
            },
        );
        return Err(api_err(
            rt,
            StatusCode::UNAUTHORIZED,
            "probe_hmac_invalid",
            ErrorClass::AuthDenied,
            clean_err,
        ));
    }

    Ok(node_id.to_string())
}

pub(super) async fn api_probe_heartbeat_handler(
    State(state): State<Arc<KernelState>>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    let body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    let header_node_id = match verify_probe_hmac_request(&state, &rt, &parts.headers, &body) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut hb: ProbeHeartbeat = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_heartbeat_json",
                ErrorClass::PolicyBlocked,
                "invalid ProbeHeartbeat JSON payload",
            );
        }
    };

    hb.node_id = hb.node_id.trim().to_string();
    if hb.node_id.is_empty() || hb.node_id != header_node_id {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "probe_node_mismatch",
            ErrorClass::AuthDenied,
            "payload node_id does not match X-Cardo-Node header",
        );
    }

    let hb_db = hb.clone();
    let received_at = match state.with_store(move |s| s.upsert_heartbeat(&hb_db)).await {
        Ok(ts) => ts,
        Err(err) => {
            warn!(
                error = %scrub_text(&rt, &err.to_string()),
                "failed to persist probe heartbeat"
            );
            return api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "heartbeat_persist_failed",
                ErrorClass::Internal,
                "failed to persist probe heartbeat",
            );
        }
    };

    let is_default_ws = hb
        .workspace_id
        .as_deref()
        .map(str::trim)
        .is_none_or(|w| w.is_empty() || w == crate::store::DEFAULT_WORKSPACE_ID);
    if is_default_ws {
        let _ = rt
            .modules
            .mesh()
            .ingest_probe_heartbeat_at(hb.clone(), received_at);
        if let Ok(mut net_guard) = state.network_snapshot.write() {
            *net_guard = None;
        }
        if let Ok(mut hub_guard) = state.hub_snapshot.write() {
            *hub_guard = None;
        }
    }

    Json(ApiEnvelope::ok(ProbeHeartbeatAck {
        accepted: true,
        node_id: hb.node_id,
    }))
    .into_response()
}

pub(super) async fn api_probe_logs_handler(
    State(state): State<Arc<KernelState>>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    if !rt.config.ledger.accept_probe_logs {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "probe_logs_disabled",
            ErrorClass::PolicyBlocked,
            "probe log ingestion is disabled in config",
        );
    }

    let (parts, body) = req.into_parts();
    let body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    let header_node_id = match verify_probe_hmac_request(&state, &rt, &parts.headers, &body) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut batch: ProbeLogBatch = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_probe_logs_json",
                ErrorClass::PolicyBlocked,
                "invalid ProbeLogBatch JSON payload",
            );
        }
    };

    batch.node_id = batch.node_id.trim().to_string();
    if batch.node_id.is_empty() || batch.node_id != header_node_id {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "probe_node_mismatch",
            ErrorClass::AuthDenied,
            "payload node_id does not match X-Cardo-Node header",
        );
    }

    if batch.records.len() > MAX_PROBE_LOG_BATCH_RECORDS {
        return api_err(
            &rt,
            StatusCode::PAYLOAD_TOO_LARGE,
            "probe_log_batch_too_large",
            ErrorClass::PolicyBlocked,
            format!("probe log batch exceeds maximum of {MAX_PROBE_LOG_BATCH_RECORDS} records"),
        );
    }

    for rec in &mut batch.records {
        let bounded = safe_utf8_prefix(&rec.message, MAX_PROBE_LOG_MESSAGE_BYTES);
        rec.message = scrub_text(&rt, bounded);
    }

    let node_id = batch.node_id.clone();
    let persisted = match state.with_store(move |s| s.insert_probe_logs(&batch)).await {
        Ok(n) => n,
        Err(err) => {
            warn!(
                error = %scrub_text(&rt, &err.to_string()),
                "failed to persist probe log batch"
            );
            return api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "probe_logs_persist_failed",
                ErrorClass::Internal,
                "failed to persist probe log batch",
            );
        }
    };

    Json(ApiEnvelope::ok(ProbeLogsAck {
        ingested: persisted,
        node_id,
    }))
    .into_response()
}
