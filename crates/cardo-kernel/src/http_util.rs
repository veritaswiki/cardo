//! Shared HTTP helpers for `cardo-kernel` (`api/` and `proxy/`):
//! - Mandatory `vault_ref` + built-in redaction on **100%** of HTTP & JSON-RPC error responses
//! - Canonical `emit_gateway_pulse` & `emit_workspace_pulse` helpers
//! - Dynamic `server.max_request_body_bytes` bounded request body reader
//! - Unified multi-tenant caller authentication (`cardo_sid_` sessions, `cardo_pat_` tokens,
//!   legacy `admin_bearer_token`/`admin_session_secret`, and backward-compatible open dev mode)
//! - Secure HttpOnly cookie builders & RFC 8707 `WWW-Authenticate` helpers

use crate::state::{KernelState, RuntimeState};
use crate::store::{DEFAULT_WORKSPACE_ID, SessionAuthRecord, UserRow, WorkspaceRow};
use crate::tenant::TenantTokenEntry;
use axum::Json;
use axum::body::{Body, Bytes};
use axum::http::header::HeaderValue;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use cardo_core::config::AuthSchemeRequirement;
use cardo_core::crypto::hash_token_sha256_hex;
use cardo_core::model::{
    ApiEnvelope, ErrorClass, Severity, StreamEvent, StreamKind, WorkspaceRole,
};
use cardo_core::module::{AuthError, AuthPrincipal, AuthRequest, AuthScheme};
use cardo_core::redact::redact_text;
use chrono::Utc;
use std::collections::BTreeMap;

pub const SESSION_COOKIE_NAME: &str = "cardo_session";
pub const OAUTH_STATE_COOKIE_NAME: &str = "cardo_oauth_state";

/// Scrubs text through BOTH the live `VaultRefSlot` (applying `vault.extra_redact_patterns`)
/// and built-in `cardo_core::redact::redact_text`.
pub fn scrub_text(rt: &RuntimeState, input: &str) -> String {
    let custom = rt.modules.vault_ref().redact_text(input);
    redact_text(&custom)
}

/// Emits a standardized `ApiEnvelope` error response whose `message` is ALWAYS
/// scrubbed through `rt.modules.vault_ref().redact_text(...)` + `redact_text(...)`.
pub fn api_err(
    rt: &RuntimeState,
    status: StatusCode,
    code: &str,
    err_class: ErrorClass,
    message: impl AsRef<str>,
) -> Response {
    let clean = scrub_text(rt, message.as_ref());
    (
        status,
        Json(ApiEnvelope::<serde_json::Value>::err(
            code, err_class, clean,
        )),
    )
        .into_response()
}

/// Emits a standardized JSON-RPC 2.0 error response whose `message` is ALWAYS
/// scrubbed through `rt.modules.vault_ref().redact_text(...)` + `redact_text(...)`.
pub fn jsonrpc_err(
    rt: &RuntimeState,
    status: StatusCode,
    id: Option<serde_json::Value>,
    code: i64,
    err_class: ErrorClass,
    message: impl AsRef<str>,
    extra_data: Option<serde_json::Value>,
) -> Response {
    let clean = scrub_text(rt, message.as_ref());
    let mut data = match extra_data {
        Some(serde_json::Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    data.insert(
        "err_class".to_string(),
        serde_json::Value::String(err_class.as_str().to_string()),
    );
    let mut payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(serde_json::Value::Null),
        "error": {
            "code": code,
            "message": clean,
            "data": serde_json::Value::Object(data),
        }
    });
    rt.modules.vault_ref().redact_json(&mut payload);
    (status, Json(payload)).into_response()
}

/// Parameters for `emit_gateway_pulse` / `emit_workspace_pulse`.
pub struct PulseParams<'a> {
    pub req_id: Option<String>,
    pub source: String,
    pub endpoint_id: Option<String>,
    pub kind: StreamKind,
    pub severity: Severity,
    pub status: Option<u16>,
    pub err_class: ErrorClass,
    pub ttft_ms: Option<u64>,
    pub total_ms: Option<u64>,
    pub bytes: Option<u64>,
    pub summary: &'a str,
}

/// Emits a non-blocking Yang -> Yin `StreamEvent` pulse onto `KernelState::pulse_tx`
/// scoped to the default workspace.
pub fn emit_gateway_pulse(state: &KernelState, params: PulseParams<'_>) {
    emit_workspace_pulse(state, None, None, params);
}

/// Emits a non-blocking Yang -> Yin `StreamEvent` pulse tagged with a specific
/// tenant `workspace_id` and optional `used_token_id` for async `last_used_at` updates.
pub fn emit_workspace_pulse(
    state: &KernelState,
    workspace_id: Option<String>,
    used_token_id: Option<String>,
    params: PulseParams<'_>,
) {
    state.emit_pulse_for_workspace(
        StreamEvent {
            ts: Utc::now(),
            req_id: params
                .req_id
                .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string()),
            source: params.source,
            endpoint_id: params.endpoint_id,
            kind: params.kind,
            severity: params.severity,
            status: params.status,
            err_class: params.err_class,
            ttft_ms: params.ttft_ms,
            total_ms: params.total_ms,
            bytes: params.bytes,
            redacted_summary: params.summary.to_string(),
        },
        workspace_id,
        used_token_id,
    );
}

/// Returns a standardized `503 Service Unavailable` response with `Retry-After: 1`
/// when the bounded Yang-plane inflight stream semaphore is saturated.
pub fn overloaded_503_response(rt: &RuntimeState) -> Response {
    let mut resp = api_err(
        rt,
        StatusCode::SERVICE_UNAVAILABLE,
        "overloaded",
        ErrorClass::RateLimited,
        "server inflight stream limit reached; retry shortly",
    );
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    resp
}

/// Converts an Axum `HeaderMap` into a lowercase `BTreeMap<String, String>`.
/// `http::HeaderName::as_str()` is already guaranteed lowercase ASCII.
pub fn headers_to_btreemap(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in headers {
        if let Ok(s) = v.to_str() {
            map.insert(k.as_str().to_owned(), s.to_owned());
        }
    }
    map
}

/// Extracts a named cookie value from all `Cookie` request headers.
pub fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for hv in headers.get_all(header::COOKIE) {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=')
                && k.trim() == name
            {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

/// Extracts an `Authorization: Bearer <token>` value from `headers`.
pub fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, rest) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let tok = rest.trim();
    if tok.is_empty() || tok.chars().any(char::is_whitespace) {
        None
    } else {
        Some(tok.to_string())
    }
}

/// Extracts a Cardo session token (`cardo_sid_...` or legacy admin session) from
/// `Authorization: Bearer`, `X-Cardo-Session`, or `Cookie: cardo_session=...`.
pub fn extract_session_token(headers: &HeaderMap) -> Option<String> {
    if let Some(bearer) = extract_bearer_token(headers) {
        return Some(bearer);
    }
    if let Some(hdr) = headers
        .get("x-cardo-session")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(hdr.to_string());
    }
    extract_cookie_value(headers, SESSION_COOKIE_NAME)
}

/// Determines whether cookies should carry the `Secure` attribute based on
/// explicit `accounts.cookie_secure`, `public_base_url`, or `X-Forwarded-Proto`.
pub fn should_set_secure_cookie(rt: &RuntimeState, headers: &HeaderMap) -> bool {
    if let Some(explicit) = rt.config.identity.accounts.cookie_secure {
        return explicit;
    }
    if let Some(proto) = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        && proto.trim().eq_ignore_ascii_case("https")
    {
        return true;
    }
    rt.config
        .identity
        .accounts
        .public_base_url
        .as_deref()
        .is_some_and(|u| u.trim().starts_with("https://"))
}

pub fn build_session_cookie_header(
    rt: &RuntimeState,
    headers: &HeaderMap,
    value: &str,
    max_age_secs: u64,
) -> String {
    let secure = if should_set_secure_cookie(rt, headers) {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{SESSION_COOKIE_NAME}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{secure}"
    )
}

pub fn build_clear_session_cookie_header(rt: &RuntimeState, headers: &HeaderMap) -> String {
    build_session_cookie_header(rt, headers, "", 0)
}

pub fn build_oauth_state_cookie_header(
    rt: &RuntimeState,
    headers: &HeaderMap,
    value: &str,
    max_age_secs: u64,
) -> String {
    let secure = if should_set_secure_cookie(rt, headers) {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{OAUTH_STATE_COOKIE_NAME}={value}; Path=/api/auth/oauth; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{secure}"
    )
}

pub fn append_set_cookie(resp: &mut Response, cookie_val: &str) {
    if let Ok(hv) = HeaderValue::from_str(cookie_val) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
}

/// Builds the RFC 8707 canonical resource URI for authentication & `WWW-Authenticate`.
pub fn build_resource_uri(rt: &RuntimeState, headers: &HeaderMap, norm_path: &str) -> String {
    if let Some(ref oauth) = rt.config.identity.oauth21
        && !oauth.public_base_url.trim().is_empty()
    {
        return format!(
            "{}{}",
            oauth.public_base_url.trim_end_matches('/'),
            norm_path
        );
    }
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let proto = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("http");
        return format!("{proto}://{host}{norm_path}");
    }
    norm_path.to_string()
}

/// Resolves the canonical public base URL for OAuth callbacks from
/// `identity.accounts.public_base_url`, incoming `Host` / `X-Forwarded-Proto`, or `server` bind.
pub fn resolve_public_base_url(rt: &RuntimeState, headers: &HeaderMap) -> String {
    if let Some(ref pub_url) = rt.config.identity.accounts.public_base_url
        && !pub_url.trim().is_empty()
    {
        return pub_url.trim().trim_end_matches('/').to_string();
    }
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let proto = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| matches!(*s, "http" | "https"))
            .unwrap_or("http");
        return format!("{proto}://{}", host.trim().trim_end_matches('/'));
    }
    format!(
        "http://{}:{}",
        rt.config.server.bind_host, rt.config.server.port
    )
}

/// Formats an `AuthError` into a redacted HTTP error response preserving `WWW-Authenticate`.
pub fn auth_error_response(rt: &RuntimeState, err: &AuthError) -> Response {
    let status = StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::UNAUTHORIZED);
    let mut resp = api_err(
        rt,
        status,
        "auth_denied",
        ErrorClass::AuthDenied,
        err.to_string(),
    );
    if let Some(www) = err.www_authenticate()
        && let Ok(hv) = HeaderValue::from_str(www)
    {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
    }
    resp
}

pub fn has_admin_auth_configured(rt: &RuntimeState) -> bool {
    rt.config.identity.admin_bearer_token.is_some()
        || rt.config.identity.admin_session_secret.is_some()
}

#[derive(Debug, Clone)]
pub enum CallerKind {
    OpenDev,
    LegacyAdmin,
    User {
        user: UserRow,
        session_id: String,
        workspace: WorkspaceRow,
    },
    ApiToken {
        token: TenantTokenEntry,
    },
}

#[derive(Debug, Clone)]
pub struct CallerContext {
    pub kind: CallerKind,
    pub workspace_id: String,
    pub role: WorkspaceRole,
    pub principal: AuthPrincipal,
}

impl CallerContext {
    pub fn is_default_workspace(&self) -> bool {
        self.workspace_id == DEFAULT_WORKSPACE_ID
    }

    pub fn can_mutate_control_plane(&self) -> bool {
        match &self.kind {
            CallerKind::OpenDev | CallerKind::LegacyAdmin => true,
            CallerKind::User { user, .. } => {
                self.role.can_edit_resources()
                    && (user.is_superadmin || self.role.can_manage_workspace())
            }
            CallerKind::ApiToken { token } => {
                token.has_scope("control:apply") || token.has_scope("control:plan")
            }
        }
    }
}

/// Resolves an authenticated multi-tenant user session (`cardo_sid_...`).
/// Returns `Ok(None)` when no `cardo_sid_` token is presented or the session is invalid/expired.
pub async fn resolve_optional_user_session(
    state: &KernelState,
    headers: &HeaderMap,
) -> Option<SessionAuthRecord> {
    let token = extract_session_token(headers)?;
    if !token.starts_with("cardo_sid_") {
        return None;
    }
    let token_hash = hash_token_sha256_hex(&token);
    let rec = state
        .with_store(move |s| s.resolve_user_session(&token_hash))
        .await
        .ok()??;
    let now = Utc::now();
    if now.signed_duration_since(rec.last_seen_at).num_seconds() >= 60 {
        let sid = rec.session_id.clone();
        let _ = state.with_store(move |s| s.touch_user_session(&sid)).await;
    }
    Some(rec)
}

/// Requires an authenticated multi-tenant user session (`cardo_sid_...`), returning `401` otherwise.
pub async fn require_user_session(
    state: &KernelState,
    rt: &RuntimeState,
    headers: &HeaderMap,
) -> std::result::Result<SessionAuthRecord, Response> {
    match resolve_optional_user_session(state, headers).await {
        Some(rec) => Ok(rec),
        None => Err(api_err(
            rt,
            StatusCode::UNAUTHORIZED,
            "auth_required",
            ErrorClass::AuthDenied,
            "authenticated user session required",
        )),
    }
}

/// Enforces authentication + workspace isolation on `/api/*` and `/cardo/mcp`:
/// 1. Accepts `cardo_sid_...` user sessions with strict `X-Cardo-Workspace` membership checks (`403` on non-member).
/// 2. Accepts scoped `cardo_pat_...` tokens when `required_pat_scope` is provided.
/// 3. Preserves legacy `admin_bearer_token` / `admin_session_secret` auth on `"default"` workspace.
/// 4. Preserves open dev/test access ONLY when `users == 0 && !accounts.require_auth && !has_admin_auth_configured`.
pub async fn require_caller_auth(
    state: &KernelState,
    rt: &RuntimeState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    required_pat_scope: Option<&str>,
) -> std::result::Result<CallerContext, Response> {
    let requested_ws = headers
        .get("x-cardo-workspace")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    // 1. User Session (`cardo_sid_...`)
    if let Some(presented) = extract_session_token(headers) {
        if presented.starts_with("cardo_sid_") {
            let token_hash = hash_token_sha256_hex(&presented);
            let session_opt = state
                .with_store(move |s| s.resolve_user_session(&token_hash))
                .await
                .ok()
                .flatten();
            let Some(session) = session_opt else {
                return Err(api_err(
                    rt,
                    StatusCode::UNAUTHORIZED,
                    "invalid_session",
                    ErrorClass::AuthDenied,
                    "session expired or invalid",
                ));
            };

            let target_ws_id = requested_ws
                .clone()
                .unwrap_or_else(|| session.active_workspace_id.clone());
            let uid_for_lookup = session.user.id.clone();
            let ws_for_lookup = target_ws_id.clone();
            let membership = state
                .with_store(move |s| s.get_workspace_membership(&ws_for_lookup, &uid_for_lookup))
                .await
                .ok()
                .flatten();

            let (workspace, role) = match membership {
                Some(pair) => pair,
                None if requested_ws.is_some() => {
                    return Err(api_err(
                        rt,
                        StatusCode::FORBIDDEN,
                        "workspace_forbidden",
                        ErrorClass::AuthDenied,
                        "not a member of requested workspace",
                    ));
                }
                None => {
                    // Fallback to caller's first remaining workspace if active workspace was removed.
                    let uid = session.user.id.clone();
                    let fallback = state
                        .with_store(move |s| {
                            let workspaces = s.list_user_workspaces(&uid)?;
                            if let Some(first) = workspaces.first() {
                                s.get_workspace_membership(&first.id, &uid)
                            } else {
                                Ok(None)
                            }
                        })
                        .await
                        .ok()
                        .flatten();
                    match fallback {
                        Some(pair) => pair,
                        None => {
                            return Err(api_err(
                                rt,
                                StatusCode::FORBIDDEN,
                                "workspace_forbidden",
                                ErrorClass::AuthDenied,
                                "no accessible workspace for user",
                            ));
                        }
                    }
                }
            };

            let now = Utc::now();
            if now
                .signed_duration_since(session.last_seen_at)
                .num_seconds()
                >= 60
            {
                let sid = session.session_id.clone();
                let _ = state.with_store(move |s| s.touch_user_session(&sid)).await;
            }

            let ws_id = workspace.id.clone();
            let principal = AuthPrincipal {
                subject: format!("user:{}", session.user.username),
                scheme: AuthScheme::AdminSession,
                scopes: vec![format!("workspace:{}", role.as_str())],
                audience: Some(ws_id.clone()),
                client_id: Some(session.user.id.clone()),
            };
            return Ok(CallerContext {
                kind: CallerKind::User {
                    user: session.user,
                    session_id: session.session_id,
                    workspace,
                },
                workspace_id: ws_id,
                role,
                principal,
            });
        }

        // 2. Scoped Workspace API Token (`cardo_pat_...`)
        if presented.starts_with("cardo_pat_") {
            let table = state.tenant_routes.load();
            let Some(entry) = table.resolve_pat(&presented).cloned() else {
                return Err(api_err(
                    rt,
                    StatusCode::UNAUTHORIZED,
                    "invalid_api_token",
                    ErrorClass::AuthDenied,
                    "API token is invalid, expired, or revoked",
                ));
            };
            if let Some(ref req_ws) = requested_ws
                && req_ws != &entry.workspace_id
            {
                return Err(api_err(
                    rt,
                    StatusCode::FORBIDDEN,
                    "workspace_forbidden",
                    ErrorClass::AuthDenied,
                    "API token is not authorized for requested workspace",
                ));
            }
            match required_pat_scope {
                Some(scope) if entry.has_scope(scope) => {}
                Some(_) => {
                    return Err(api_err(
                        rt,
                        StatusCode::FORBIDDEN,
                        "insufficient_scope",
                        ErrorClass::AuthDenied,
                        "API token lacks required scope",
                    ));
                }
                None => {
                    return Err(api_err(
                        rt,
                        StatusCode::FORBIDDEN,
                        "pat_not_permitted",
                        ErrorClass::AuthDenied,
                        "API token cannot access this endpoint",
                    ));
                }
            }
            let ws_id = entry.workspace_id.clone();
            let principal = AuthPrincipal {
                subject: format!("pat:{}", entry.token_id),
                scheme: AuthScheme::StaticBearer,
                scopes: entry.scopes.clone(),
                audience: Some(ws_id.clone()),
                client_id: Some(entry.token_id.clone()),
            };
            return Ok(CallerContext {
                kind: CallerKind::ApiToken { token: entry },
                workspace_id: ws_id,
                role: WorkspaceRole::Member,
                principal,
            });
        }
    }

    // 3. Legacy Admin Credentials (`admin_bearer_token` / `admin_session_secret`)
    if has_admin_auth_configured(rt) {
        let hdr_map = headers_to_btreemap(headers);
        let effective_scheme = if path.starts_with("/api/")
            && matches!(
                rt.config.control_mcp.auth_scheme,
                AuthSchemeRequirement::AdminBearer | AuthSchemeRequirement::None
            ) {
            AuthSchemeRequirement::AdminSession
        } else {
            rt.config.control_mcp.auth_scheme
        };
        let auth_req = AuthRequest {
            method: method.as_str().to_string(),
            path: path.to_string(),
            authorization: hdr_map.get("authorization").cloned(),
            headers: hdr_map,
            required_scheme: Some(effective_scheme),
            resource_uri: Some(build_resource_uri(rt, headers, path)),
        };
        match rt.modules.identity().authenticate(&auth_req).await {
            Ok(principal) => {
                if let Some(ref req_ws) = requested_ws
                    && req_ws != DEFAULT_WORKSPACE_ID
                {
                    return Err(api_err(
                        rt,
                        StatusCode::FORBIDDEN,
                        "workspace_forbidden",
                        ErrorClass::AuthDenied,
                        "legacy admin credentials are scoped to default workspace only",
                    ));
                }
                return Ok(CallerContext {
                    kind: CallerKind::LegacyAdmin,
                    workspace_id: DEFAULT_WORKSPACE_ID.to_string(),
                    role: WorkspaceRole::Owner,
                    principal,
                });
            }
            Err(err) => {
                let summary = format!("{method} {path} admin auth denied");
                emit_gateway_pulse(
                    state,
                    PulseParams {
                        req_id: None,
                        source: "admin_api".to_string(),
                        endpoint_id: None,
                        kind: StreamKind::AuditEvent,
                        severity: Severity::Warn,
                        status: Some(err.http_status()),
                        err_class: ErrorClass::AuthDenied,
                        ttft_ms: None,
                        total_ms: None,
                        bytes: None,
                        summary: &summary,
                    },
                );
                return Err(auth_error_response(rt, &err));
            }
        }
    }

    // 4. Multi-tenant accounts gate vs backward-compatible open dev mode
    let user_count = state.with_store(|s| s.count_users()).await.unwrap_or(0);
    let auth_required = rt.config.identity.accounts.enabled
        && (rt.config.identity.accounts.require_auth || user_count > 0);
    if auth_required {
        let summary = format!("{method} {path} auth required");
        emit_gateway_pulse(
            state,
            PulseParams {
                req_id: None,
                source: "admin_api".to_string(),
                endpoint_id: None,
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
        return Err(api_err(
            rt,
            StatusCode::UNAUTHORIZED,
            "auth_required",
            ErrorClass::AuthDenied,
            "authentication required",
        ));
    }

    Ok(CallerContext {
        kind: CallerKind::OpenDev,
        workspace_id: DEFAULT_WORKSPACE_ID.to_string(),
        role: WorkspaceRole::Owner,
        principal: AuthPrincipal {
            subject: "local-admin".to_string(),
            scheme: AuthScheme::Anonymous,
            scopes: vec!["cardo:admin".to_string()],
            audience: None,
            client_id: None,
        },
    })
}

/// Backward-compatible wrapper preserving `require_admin_auth` call sites while enforcing
/// multi-tenant session & RBAC rules.
pub async fn require_admin_auth(
    state: &KernelState,
    rt: &RuntimeState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> std::result::Result<AuthPrincipal, Response> {
    require_caller_auth(state, rt, method, path, headers, None)
        .await
        .map(|ctx| ctx.principal)
}

/// Returns the longest valid UTF-8 prefix of `s` whose byte length does not exceed `max_bytes`.
/// Never panics on multi-byte UTF-8 boundaries or short strings.
pub fn safe_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    s.get(..end).unwrap_or("")
}

/// Reads an HTTP request body dynamically capped by the live hot-reloaded
/// `rt.config.server.max_request_body_bytes` (minimum 1024 bytes).
pub async fn read_body_bounded(
    rt: &RuntimeState,
    headers: &HeaderMap,
    body: Body,
) -> std::result::Result<Bytes, Response> {
    let max_body = rt.config.server.max_request_body_bytes.max(1024);
    if let Some(len) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && len > max_body
    {
        return Err(api_err(
            rt,
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            ErrorClass::PolicyBlocked,
            "request body exceeds max_request_body_bytes",
        ));
    }
    axum::body::to_bytes(body, max_body).await.map_err(|_| {
        api_err(
            rt,
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            ErrorClass::PolicyBlocked,
            "request body exceeds max_request_body_bytes",
        )
    })
}
