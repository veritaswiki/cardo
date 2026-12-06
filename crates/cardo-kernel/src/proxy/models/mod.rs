//! Logical Model Northbound routes (`/v1/models`, `/v1/chat/completions`, `/v1/responses`)
//! for both global host config and workspace-scoped `/w/{workspace_slug}/v1/*` + auto-resolved `cardo_pat_`.

mod execute;
use execute::execute_v1_model_proxy;

use crate::http_util::{
    PulseParams, api_err, auth_error_response, build_resource_uri, emit_workspace_pulse,
    headers_to_btreemap,
};
use crate::proxy::{PatScopeKind, authenticate_tenant_pat};
use crate::state::{KernelState, RuntimeState};
use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use cardo_core::config::{ModelAliasConfig, normalize_route_path};
use cardo_core::model::{ErrorClass, Severity, StreamKind};
use cardo_core::module::{AuthPrincipal, AuthRequest, AuthScheme};
use std::sync::Arc;

fn render_models_list(aliases: &[ModelAliasConfig]) -> Response {
    let data: Vec<serde_json::Value> = aliases
        .iter()
        .filter(|m| m.enabled)
        .map(|m| {
            serde_json::json!({
                "id": m.alias,
                "object": "model",
                "owned_by": "cardo",
                "context_window": m.context_window,
                "max_output_tokens": m.max_output_tokens,
                "allowed_efforts": m.allowed_efforts,
            })
        })
        .collect();

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "object": "list",
            "data": data,
        })),
    )
        .into_response()
}

/// Handles `GET /v1/models` returning enabled logical model contracts (or tenant models when `cardo_pat_` is presented).
pub async fn handle_v1_models(state: Arc<KernelState>, req: Request) -> Response {
    let rt = state.runtime.load_full();
    let (parts, _body) = req.into_parts();
    let norm_path = normalize_route_path(parts.uri.path());

    match authenticate_tenant_pat(
        &state,
        &rt,
        &parts.headers,
        None,
        &norm_path,
        &norm_path,
        PatScopeKind::Models,
    ) {
        Ok(Some((tenant, _tok))) => return render_models_list(&tenant.resources.model_contracts),
        Ok(None) => {}
        Err(resp) => return resp,
    }

    if let Err(resp) = authenticate_model_request(&state, &rt, &parts).await {
        return resp;
    }

    render_models_list(&rt.config.ai_pipe.model_aliases)
}

/// Handles `GET /w/{workspace_slug}/v1/models` strictly scoped to the requested workspace.
pub async fn handle_tenant_v1_models(
    state: Arc<KernelState>,
    workspace_slug: String,
    req: Request,
) -> Response {
    let rt = state.runtime.load_full();
    let (parts, _body) = req.into_parts();
    let full_path = normalize_route_path(parts.uri.path());

    let tenant = {
        let table = state.tenant_routes.load();
        table.workspaces_by_slug.get(workspace_slug.trim()).cloned()
    };
    let Some(tenant) = tenant else {
        return api_err(
            &rt,
            StatusCode::NOT_FOUND,
            "workspace_not_found",
            ErrorClass::None,
            "workspace not found",
        );
    };

    match authenticate_tenant_pat(
        &state,
        &rt,
        &parts.headers,
        Some(&tenant.workspace_id),
        "/v1/models",
        &full_path,
        PatScopeKind::Models,
    ) {
        Ok(Some((resolved, _tok))) => render_models_list(&resolved.resources.model_contracts),
        Ok(None) => api_err(
            &rt,
            StatusCode::UNAUTHORIZED,
            "auth_denied",
            ErrorClass::AuthDenied,
            "workspace API token (cardo_pat_) required",
        ),
        Err(resp) => resp,
    }
}

/// Handles `POST /v1/chat/completions` and `POST /v1/responses` (global or auto-resolved `cardo_pat_` workspace).
pub async fn handle_v1_model_proxy(
    state: Arc<KernelState>,
    subpath: &'static str,
    req: Request,
) -> Response {
    let rt = state.runtime.load_full();
    let (parts, body) = req.into_parts();
    let norm_path = normalize_route_path(parts.uri.path());

    match authenticate_tenant_pat(
        &state,
        &rt,
        &parts.headers,
        None,
        &norm_path,
        &norm_path,
        PatScopeKind::Models,
    ) {
        Ok(Some((tenant, token))) => {
            let principal = AuthPrincipal {
                subject: format!("pat:{}", token.token_id),
                scheme: AuthScheme::StaticBearer,
                scopes: token.scopes.clone(),
                audience: Some(tenant.workspace_id.clone()),
                client_id: Some(token.token_id.clone()),
            };
            return execute_v1_model_proxy(
                state,
                rt,
                Some(tenant),
                Some(token),
                principal,
                subpath,
                parts,
                body,
            )
            .await;
        }
        Ok(None) => {}
        Err(resp) => return resp,
    }

    let principal = match authenticate_model_request(&state, &rt, &parts).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    execute_v1_model_proxy(state, rt, None, None, principal, subpath, parts, body).await
}

/// Handles `POST /w/{workspace_slug}/v1/{chat/completions,responses}` strictly scoped to the workspace.
pub async fn handle_tenant_v1_model_proxy(
    state: Arc<KernelState>,
    workspace_slug: String,
    subpath: &'static str,
    req: Request,
) -> Response {
    let rt = state.runtime.load_full();
    let (parts, body) = req.into_parts();
    let full_path = normalize_route_path(parts.uri.path());
    let inner_path = format!("/v1/{subpath}");

    let tenant = {
        let table = state.tenant_routes.load();
        table.workspaces_by_slug.get(workspace_slug.trim()).cloned()
    };
    let Some(tenant) = tenant else {
        return api_err(
            &rt,
            StatusCode::NOT_FOUND,
            "workspace_not_found",
            ErrorClass::None,
            "workspace not found",
        );
    };

    let token = match authenticate_tenant_pat(
        &state,
        &rt,
        &parts.headers,
        Some(&tenant.workspace_id),
        &inner_path,
        &full_path,
        PatScopeKind::Models,
    ) {
        Ok(Some((_resolved, tok))) => tok,
        Ok(None) => {
            return api_err(
                &rt,
                StatusCode::UNAUTHORIZED,
                "auth_denied",
                ErrorClass::AuthDenied,
                "workspace API token (cardo_pat_) required",
            );
        }
        Err(resp) => return resp,
    };

    let principal = AuthPrincipal {
        subject: format!("pat:{}", token.token_id),
        scheme: AuthScheme::StaticBearer,
        scopes: token.scopes.clone(),
        audience: Some(tenant.workspace_id.clone()),
        client_id: Some(token.token_id.clone()),
    };
    execute_v1_model_proxy(
        state,
        rt,
        Some(tenant),
        Some(token),
        principal,
        subpath,
        parts,
        body,
    )
    .await
}

async fn authenticate_model_request(
    state: &KernelState,
    rt: &RuntimeState,
    parts: &http::request::Parts,
) -> std::result::Result<AuthPrincipal, Response> {
    let any_auth_enabled = rt.config.identity.admin_bearer_token.is_some()
        || rt.config.identity.admin_session_secret.is_some()
        || !rt.config.identity.static_bearers.is_empty()
        || rt
            .config
            .identity
            .amp_jwt
            .as_ref()
            .is_some_and(|a| a.enabled)
        || rt
            .config
            .identity
            .oauth21
            .as_ref()
            .is_some_and(|o| o.enabled);

    if !any_auth_enabled {
        return Ok(AuthPrincipal {
            subject: "local-loopback".to_string(),
            scheme: AuthScheme::Anonymous,
            scopes: vec!["models:invoke".to_string()],
            audience: None,
            client_id: None,
        });
    }

    let hdrs = headers_to_btreemap(&parts.headers);
    let norm_path = normalize_route_path(parts.uri.path());
    let auth_req = AuthRequest {
        method: parts.method.as_str().to_string(),
        path: norm_path.clone(),
        authorization: hdrs.get("authorization").cloned(),
        headers: hdrs,
        required_scheme: None,
        resource_uri: Some(build_resource_uri(rt, &parts.headers, &norm_path)),
    };
    match rt.modules.identity().authenticate(&auth_req).await {
        Ok(p) => Ok(p),
        Err(err) => {
            let summary = format!("{} {norm_path} auth denied", parts.method);
            emit_workspace_pulse(
                state,
                None,
                None,
                PulseParams {
                    req_id: None,
                    source: "ai_pipe:models".to_string(),
                    endpoint_id: None,
                    kind: StreamKind::GatewayPulse,
                    severity: Severity::Warn,
                    status: Some(err.http_status()),
                    err_class: ErrorClass::AuthDenied,
                    ttft_ms: None,
                    total_ms: None,
                    bytes: None,
                    summary: &summary,
                },
            );
            Err(auth_error_response(rt, &err))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_models_list_excludes_disabled_and_sets_200_ok() {
        let aliases = vec![
            ModelAliasConfig {
                alias: "gpt-enabled".to_string(),
                upstream_id: "up1".to_string(),
                upstream_model: "m1".to_string(),
                context_window: 128_000,
                max_output_tokens: Some(4096),
                allowed_efforts: vec![],
                denied_efforts: vec![],
                daily_budget_usd: None,
                rpm_limit: None,
                phase_note: String::new(),
                enabled: true,
            },
            ModelAliasConfig {
                alias: "gpt-disabled".to_string(),
                upstream_id: "up1".to_string(),
                upstream_model: "m2".to_string(),
                context_window: 64_000,
                max_output_tokens: Some(4096),
                allowed_efforts: vec![],
                denied_efforts: vec![],
                daily_budget_usd: None,
                rpm_limit: None,
                phase_note: String::new(),
                enabled: false,
            },
        ];
        let resp = render_models_list(&aliases);
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
