use crate::http_util::{api_err, read_body_bounded, require_caller_auth, scrub_text};
use crate::state::KernelState;
use axum::Json;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use cardo_core::model::{ApiEnvelope, ErrorClass};
use cardo_modules::{
    ComplianceCheckRequest, CompliancePolicySummary, ComplianceVerdict,
    MAX_COMPLIANCE_PAYLOAD_BYTES, compliance_policy_summary, evaluate_compliance,
};
use std::sync::Arc;

pub(super) async fn api_compliance_status_handler(
    State(state): State<Arc<KernelState>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    if let Err(resp) = require_caller_auth(
        &state,
        &rt,
        &Method::GET,
        "/api/compliance/check",
        &headers,
        Some("admin:read"),
    )
    .await
    {
        return resp;
    }

    let summary: CompliancePolicySummary = compliance_policy_summary();
    Json(ApiEnvelope::ok(summary)).into_response()
}

pub(super) async fn api_compliance_check_handler(
    State(state): State<Arc<KernelState>>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    if let Err(resp) = require_caller_auth(
        &state,
        &rt,
        &Method::POST,
        "/api/compliance/check",
        &parts.headers,
        Some("admin:read"),
    )
    .await
    {
        return resp;
    }

    let raw_body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    if raw_body.len() > MAX_COMPLIANCE_PAYLOAD_BYTES {
        return api_err(
            &rt,
            StatusCode::PAYLOAD_TOO_LARGE,
            "compliance_payload_too_large",
            ErrorClass::PolicyBlocked,
            format!(
                "compliance payload exceeds maximum allowed size ({} > {MAX_COMPLIANCE_PAYLOAD_BYTES} bytes)",
                raw_body.len()
            ),
        );
    }

    let parsed: ComplianceCheckRequest = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_compliance_request",
                ErrorClass::ConfigInvalid,
                "expected valid JSON ComplianceCheckRequest body",
            );
        }
    };

    let mut verdict: ComplianceVerdict = evaluate_compliance(&parsed);
    for violation in &mut verdict.violations {
        violation.detail = scrub_text(&rt, &violation.detail);
        violation.field = scrub_text(&rt, &violation.field);
    }

    Json(ApiEnvelope::ok(verdict)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{auth, tokens};
    use axum::body::Body;
    use axum::http::{HeaderValue, header};
    use cardo_core::config::{CardoConfig, SecretRef};
    use cardo_core::crypto::write_file_0600;
    use cardo_modules::control_mcp_manifest_sha256;

    fn init_compliance_test_state(
        admin_token: Option<&str>,
    ) -> (tempfile::TempDir, Arc<KernelState>) {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = CardoConfig::default();
        cfg.server.data_dir = dir.path().join("data");
        cfg.identity.accounts.enabled = true;
        if let Some(tok) = admin_token {
            let tok_path = dir.path().join("admin.token");
            write_file_0600(&tok_path, tok.as_bytes()).unwrap();
            cfg.identity.admin_bearer_token =
                Some(SecretRef::new(format!("file:{}", tok_path.display())));
        }
        let (state, _rx) = KernelState::initialize(cfg, None).unwrap();
        (dir, state)
    }

    async fn decode_json(resp: Response) -> (StatusCode, serde_json::Value) {
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes).unwrap();
        (status, body)
    }

    #[tokio::test]
    async fn api_compliance_check_enforces_401_403_and_redacts_violations() {
        let admin_tok = ["cardo_admin_", "0123456789abcdef0123456789abcdef"].concat();
        let (_dir, state) = init_compliance_test_state(Some(&admin_tok));

        let unauth_req = Request::builder()
            .method(Method::POST)
            .uri("/api/compliance/check")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"model_id":"gemini-4-neon"}"#))
            .unwrap();
        let (unauth_status, _) =
            decode_json(api_compliance_check_handler(State(Arc::clone(&state)), unauth_req).await)
                .await;
        assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);

        let (unauth_get_status, _) = decode_json(
            api_compliance_status_handler(State(Arc::clone(&state)), HeaderMap::new()).await,
        )
        .await;
        assert_eq!(unauth_get_status, StatusCode::UNAUTHORIZED);

        let reg_req = Request::builder()
            .method(Method::POST)
            .uri("/api/auth/register")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"username":"operator","password":"Correct-Horse-Battery-99!"}"#,
            ))
            .unwrap();
        let reg_resp = auth::api_auth_register_handler(State(Arc::clone(&state)), reg_req).await;
        assert_eq!(reg_resp.status(), StatusCode::CREATED);
        let session_token = reg_resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|raw| raw.split(';').next())
            .filter_map(|first| first.trim().strip_prefix("cardo_session="))
            .find(|tok| tok.starts_with("cardo_sid_"))
            .unwrap()
            .to_string();

        let mint_req = Request::builder()
            .method(Method::POST)
            .uri("/api/tokens")
            .header(header::AUTHORIZATION, format!("Bearer {session_token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"name":"logs-only","scopes":["logs:read"]}"#))
            .unwrap();
        let (mint_status, mint_body) = decode_json(
            tokens::api_tokens_create_handler(State(Arc::clone(&state)), mint_req).await,
        )
        .await;
        assert_eq!(mint_status, StatusCode::CREATED);
        let pat_raw = mint_body["data"]["secret"].as_str().unwrap().to_string();

        let forbidden_req = Request::builder()
            .method(Method::POST)
            .uri("/api/compliance/check")
            .header(header::AUTHORIZATION, format!("Bearer {pat_raw}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"model_id":"gemini-4-neon"}"#))
            .unwrap();
        let (forbidden_status, _) = decode_json(
            api_compliance_check_handler(State(Arc::clone(&state)), forbidden_req).await,
        )
        .await;
        assert_eq!(forbidden_status, StatusCode::FORBIDDEN);

        let auth_header = HeaderValue::from_str(&format!("Bearer {admin_tok}")).unwrap();
        let mut get_headers = HeaderMap::new();
        get_headers.insert(header::AUTHORIZATION, auth_header.clone());
        let (get_status, get_body) = decode_json(
            api_compliance_status_handler(State(Arc::clone(&state)), get_headers).await,
        )
        .await;
        assert_eq!(get_status, StatusCode::OK);
        assert_eq!(get_body["ok"], true);
        assert_eq!(
            get_body["data"]["control_mcp_manifest_sha256"],
            control_mcp_manifest_sha256()
        );

        let synthetic_secret = ["sk", "-", "complianceApiCanary9876543210"].concat();
        let bad_payload = serde_json::json!({
            "model_id": "gemini-4-carbon",
            "text": format!("leaked {synthetic_secret}"),
            "public_boundary": true
        })
        .to_string();
        let post_req = Request::builder()
            .method(Method::POST)
            .uri("/api/compliance/check")
            .header(header::AUTHORIZATION, auth_header.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(bad_payload))
            .unwrap();
        let (post_status, post_body) =
            decode_json(api_compliance_check_handler(State(Arc::clone(&state)), post_req).await)
                .await;
        assert_eq!(post_status, StatusCode::OK);
        assert_eq!(post_body["ok"], true);
        assert_eq!(post_body["data"]["allowed"], false);
        assert!(!post_body.to_string().contains(&synthetic_secret));

        let oversized_body = format!(
            r#"{{"text":"{}"}}"#,
            "x".repeat(MAX_COMPLIANCE_PAYLOAD_BYTES + 64)
        );
        let oversized_req = Request::builder()
            .method(Method::POST)
            .uri("/api/compliance/check")
            .header(header::AUTHORIZATION, auth_header)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(oversized_body))
            .unwrap();
        let (oversized_status, _) = decode_json(
            api_compliance_check_handler(State(Arc::clone(&state)), oversized_req).await,
        )
        .await;
        assert_eq!(oversized_status, StatusCode::PAYLOAD_TOO_LARGE);
    }
}
