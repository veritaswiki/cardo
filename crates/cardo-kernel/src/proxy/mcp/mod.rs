mod forward;
mod headers;
mod sse;
mod sse_unwrap;
#[cfg(test)]
mod tests;

use crate::proxy::{PatScopeKind, authenticate_operator_pat};
use crate::state::{KernelState, RuntimeState};
use axum::extract::Request;
use axum::response::Response;
use cardo_core::config::{McpProfileConfig, normalize_route_path};
use cardo_core::module::AuthScheme;
use forward::handle_mcp_proxy_inner;
use headers::{build_upstream_headers, build_upstream_url};
use std::sync::Arc;

pub(in crate::proxy) use sse::find_sse_frame_end;
pub use sse::rewrite_sse_frame;
pub use sse_unwrap::{build_unwrapped_sse_json_response, unwrap_sse_json_frame};

pub async fn handle_mcp_proxy(
    state: Arc<KernelState>,
    rt: Arc<RuntimeState>,
    profile: McpProfileConfig,
    req: Request,
) -> Response {
    let norm_path = normalize_route_path(req.uri().path());
    let token_opt = match authenticate_operator_pat(
        &state,
        &rt,
        req.headers(),
        &norm_path,
        PatScopeKind::Mcp,
    ) {
        Ok(tok) => tok,
        Err(resp) => return resp,
    };
    handle_mcp_proxy_inner(state, rt, token_opt, profile, norm_path, req).await
}

pub fn principal_satisfies_profile_scopes(
    scheme: AuthScheme,
    held_scopes: &[String],
    required_scopes: &[String],
) -> bool {
    if required_scopes.is_empty() || (scheme == AuthScheme::AmpJwt && held_scopes.is_empty()) {
        return true;
    }
    required_scopes
        .iter()
        .all(|req| held_scopes.iter().any(|held| held == "*" || held == req))
}
