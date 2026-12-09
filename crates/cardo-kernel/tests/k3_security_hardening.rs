use anyhow::{Context, Result};
use cardo_core::config::CardoConfig;
use cardo_core::model::ErrorClass;
use cardo_core::module::{AuthPrincipal, AuthScheme, ControlMcpCall};
use cardo_kernel::spawn_test_server;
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

async fn register_operator(client: &reqwest::Client, base_url: &str) -> Result<String> {
    let resp = client
        .post(format!("{base_url}/api/auth/register"))
        .json(&json!({
            "username": "alice",
            "email": "alice@example.com",
            "password": "Strong-Test-Password-2026!",
            "display_name": "Alice Operator"
        }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::CREATED);
    extract_session_cookie(&resp).context("missing cardo_session cookie on register")
}

async fn mint_pat(
    client: &reqwest::Client,
    base_url: &str,
    session_token: &str,
    name: &str,
    scopes: &[&str],
) -> Result<String> {
    let resp = client
        .post(format!("{base_url}/api/tokens"))
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {session_token}"),
        )
        .json(&json!({
            "name": name,
            "scopes": scopes,
        }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: Value = resp.json().await?;
    let secret = body
        .pointer("/data/secret")
        .and_then(Value::as_str)
        .context("missing data.secret in token creation response")?;
    Ok(secret.to_string())
}

async fn post_control_mcp(
    client: &reqwest::Client,
    base_url: &str,
    bearer: &str,
    payload: Value,
) -> Result<(StatusCode, Value)> {
    let resp = client
        .post(format!("{base_url}/cardo/mcp"))
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {bearer}"))
        .json(&payload)
        .send()
        .await?;
    let status = resp.status();
    let body: Value = resp.json().await?;
    Ok((status, body))
}

#[tokio::test]
async fn control_mcp_arguments_name_bypass_and_tier_isolation() -> Result<()> {
    let tmp = TempDir::new()?;
    let data_dir = tmp.path().join("data");
    let config_path = tmp.path().join("cardo.yaml");

    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = data_dir;
    cfg.control_mcp.allow_apply = true;
    cfg.identity.accounts.enabled = true;
    cfg.identity.accounts.require_auth = false;
    tokio::fs::write(&config_path, serde_yaml::to_string(&cfg)?).await?;

    let (addr, state, shutdown_tx) =
        spawn_test_server(cfg.clone(), Some(config_path), None).await?;
    let base_url = format!("http://{addr}");
    let client = reqwest::Client::new();

    let session_token = register_operator(&client, &base_url).await?;
    let plan_pat = mint_pat(
        &client,
        &base_url,
        &session_token,
        "plan-only",
        &["control:plan"],
    )
    .await?;
    let apply_pat = mint_pat(
        &client,
        &base_url,
        &session_token,
        "apply-pat",
        &["control:apply"],
    )
    .await?;
    let models_pat = mint_pat(
        &client,
        &base_url,
        &session_token,
        "models-only",
        &["models:invoke"],
    )
    .await?;
    let logs_pat = mint_pat(
        &client,
        &base_url,
        &session_token,
        "logs-only",
        &["logs:read"],
    )
    .await?;

    let mut proposed_cfg = cfg.clone();
    proposed_cfg.control_mcp.plan_ttl_secs = cfg.control_mcp.plan_ttl_secs + 120;
    let proposed_yaml = serde_yaml::to_string(&proposed_cfg)?;

    let (plan_status, plan_body) = post_control_mcp(
        &client,
        &base_url,
        &plan_pat,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "cardo_plan_config",
                "arguments": {
                    "proposed_yaml": proposed_yaml
                }
            }
        }),
    )
    .await?;
    assert_eq!(plan_status, StatusCode::OK);
    assert_eq!(
        plan_body
            .pointer("/result/isError")
            .and_then(Value::as_bool),
        Some(false)
    );
    let plan_id = plan_body
        .pointer("/result/structuredContent/plan_id")
        .and_then(Value::as_str)
        .context("missing plan_id")?
        .to_string();

    let before_sha = state.runtime.load().config_sha256.clone();

    for pat in [&plan_pat, &models_pat] {
        let (apply_bypass_status, apply_bypass_body) = post_control_mcp(
            &client,
            &base_url,
            pat,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "arguments": {
                        "name": "cardo_apply_plan",
                        "plan_id": plan_id
                    }
                }
            }),
        )
        .await?;
        assert!(
            apply_bypass_status == StatusCode::BAD_REQUEST
                || apply_bypass_status == StatusCode::FORBIDDEN
        );
        assert!(apply_bypass_body.get("error").is_some());
        assert_eq!(state.runtime.load().config_sha256, before_sha);

        let (rb_bypass_status, rb_bypass_body) = post_control_mcp(
            &client,
            &base_url,
            pat,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "arguments": {
                        "name": "cardo_rollback"
                    }
                }
            }),
        )
        .await?;
        assert!(
            rb_bypass_status == StatusCode::BAD_REQUEST
                || rb_bypass_status == StatusCode::FORBIDDEN
        );
        assert!(rb_bypass_body.get("error").is_some());
        assert_eq!(state.runtime.load().config_sha256, before_sha);
    }

    let rt = state.runtime.load_full();
    let ctx = state.build_runtime_context_for_logs(None).await;
    let direct_call = ControlMcpCall {
        jsonrpc_id: Some(json!(4)),
        method: "tools/call".to_string(),
        tool_name: None,
        arguments: json!({
            "name": "cardo_apply_plan",
            "plan_id": plan_id
        }),
        principal: AuthPrincipal {
            subject: "pat:test".to_string(),
            scheme: AuthScheme::StaticBearer,
            scopes: vec!["control:plan".to_string()],
            audience: None,
            client_id: None,
        },
    };
    let direct_res = rt
        .modules
        .control_mcp()
        .handle_call(&direct_call, &ctx)
        .await?;
    assert!(!direct_res.ok);
    assert_eq!(direct_res.err_class, ErrorClass::ConfigInvalid);
    assert!(direct_res.mutated_config.is_none());
    assert_eq!(
        direct_res
            .payload
            .pointer("/error/code")
            .and_then(Value::as_i64),
        Some(-32602)
    );

    let (plan_apply_status, _) = post_control_mcp(
        &client,
        &base_url,
        &plan_pat,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "cardo_apply_plan",
                "arguments": {
                    "plan_id": plan_id
                }
            }
        }),
    )
    .await?;
    assert_eq!(plan_apply_status, StatusCode::FORBIDDEN);
    assert_eq!(state.runtime.load().config_sha256, before_sha);

    let (plan_rb_status, _) = post_control_mcp(
        &client,
        &base_url,
        &plan_pat,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "cardo_rollback",
                "arguments": {}
            }
        }),
    )
    .await?;
    assert_eq!(plan_rb_status, StatusCode::FORBIDDEN);

    for tool in ["cardo_status", "cardo_logs_query", "cardo_plan_config"] {
        let (status, _) = post_control_mcp(
            &client,
            &base_url,
            &models_pat,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": tool,
                    "arguments": {}
                }
            }),
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    for tool in ["cardo_logs_query", "cardo_diagnose_pulse"] {
        let (status, body) = post_control_mcp(
            &client,
            &base_url,
            &logs_pat,
            json!({
                "jsonrpc": "2.0",
                "id": 71,
                "method": "tools/call",
                "params": {
                    "name": tool,
                    "arguments": {}
                }
            }),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body.pointer("/result/isError").and_then(Value::as_bool),
            Some(false)
        );
    }

    for tool in [
        "cardo_status",
        "cardo_plan_config",
        "cardo_apply_plan",
        "cardo_rollback",
    ] {
        let (status, _) = post_control_mcp(
            &client,
            &base_url,
            &logs_pat,
            json!({
                "jsonrpc": "2.0",
                "id": 72,
                "method": "tools/call",
                "params": {
                    "name": tool,
                    "arguments": {}
                }
            }),
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    let (apply_ok_status, apply_ok_body) = post_control_mcp(
        &client,
        &base_url,
        &apply_pat,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "cardo_apply_plan",
                "arguments": {
                    "plan_id": plan_id
                }
            }
        }),
    )
    .await?;
    assert_eq!(apply_ok_status, StatusCode::OK);
    assert_eq!(
        apply_ok_body
            .pointer("/result/isError")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_ne!(state.runtime.load().config_sha256, before_sha);

    let (reapply_status, reapply_body) = post_control_mcp(
        &client,
        &base_url,
        &apply_pat,
        json!({
            "jsonrpc": "2.0",
            "id": 81,
            "method": "tools/call",
            "params": {
                "name": "cardo_apply_plan",
                "arguments": {
                    "plan_id": plan_id
                }
            }
        }),
    )
    .await?;
    assert_eq!(reapply_status, StatusCode::OK);
    assert!(reapply_body.get("error").is_some());

    let (rb_ok_status, rb_ok_body) = post_control_mcp(
        &client,
        &base_url,
        &apply_pat,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "cardo_rollback",
                "arguments": {}
            }
        }),
    )
    .await?;
    assert_eq!(rb_ok_status, StatusCode::OK);
    assert_eq!(
        rb_ok_body
            .pointer("/result/isError")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(state.runtime.load().config_sha256, before_sha);

    let _ = shutdown_tx.send(());
    Ok(())
}

#[tokio::test]
async fn v1_model_proxy_fail_closed_in_accounts_mode_and_open_in_dev_mode() -> Result<()> {
    let tmp = TempDir::new()?;
    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = tmp.path().join("data");
    cfg.identity.accounts.enabled = true;
    cfg.identity.accounts.require_auth = false;

    let (addr, _state, shutdown_tx) = spawn_test_server(cfg, None, None).await?;
    let base_url = format!("http://{addr}");
    let client = reqwest::Client::new();

    let open_resp = client.get(format!("{base_url}/v1/models")).send().await?;
    assert_eq!(open_resp.status(), StatusCode::OK);

    let session_token = register_operator(&client, &base_url).await?;
    let models_pat = mint_pat(
        &client,
        &base_url,
        &session_token,
        "models-invoke",
        &["models:invoke"],
    )
    .await?;

    let unauth_models = client.get(format!("{base_url}/v1/models")).send().await?;
    assert_eq!(unauth_models.status(), StatusCode::UNAUTHORIZED);
    assert!(
        unauth_models
            .headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .is_some()
    );

    let unauth_chat = client
        .post(format!("{base_url}/v1/chat/completions"))
        .json(&json!({
            "model": "default",
            "messages": [{ "role": "user", "content": "ping" }]
        }))
        .send()
        .await?;
    assert_eq!(unauth_chat.status(), StatusCode::UNAUTHORIZED);
    assert!(
        unauth_chat
            .headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .is_some()
    );

    let pat_models = client
        .get(format!("{base_url}/v1/models"))
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {models_pat}"),
        )
        .send()
        .await?;
    assert_eq!(pat_models.status(), StatusCode::OK);

    let session_models = client
        .get(format!("{base_url}/v1/models"))
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {session_token}"),
        )
        .send()
        .await?;
    assert_eq!(session_models.status(), StatusCode::OK);

    let _ = shutdown_tx.send(());
    Ok(())
}

#[tokio::test]
async fn v1_model_proxy_require_auth_blocks_even_with_zero_users() -> Result<()> {
    let tmp = TempDir::new()?;
    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = tmp.path().join("data");
    cfg.identity.accounts.enabled = true;
    cfg.identity.accounts.require_auth = true;

    let (addr, _state, shutdown_tx) = spawn_test_server(cfg, None, None).await?;
    let base_url = format!("http://{addr}");
    let client = reqwest::Client::new();

    let unauth_models = client.get(format!("{base_url}/v1/models")).send().await?;
    assert_eq!(unauth_models.status(), StatusCode::UNAUTHORIZED);
    assert!(
        unauth_models
            .headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .is_some()
    );

    let unauth_chat = client
        .post(format!("{base_url}/v1/chat/completions"))
        .json(&json!({
            "model": "default",
            "messages": [{ "role": "user", "content": "ping" }]
        }))
        .send()
        .await?;
    assert_eq!(unauth_chat.status(), StatusCode::UNAUTHORIZED);

    let _ = shutdown_tx.send(());
    Ok(())
}

#[tokio::test]
async fn auth_store_failure_fails_closed_instead_of_granting_open_dev() -> Result<()> {
    let tmp = TempDir::new()?;
    let data_dir = tmp.path().join("data");
    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = data_dir.clone();
    cfg.identity.accounts.enabled = true;
    cfg.identity.accounts.require_auth = false;

    let (addr, _state, shutdown_tx) = spawn_test_server(cfg, None, None).await?;
    let base_url = format!("http://{addr}");
    let client = reqwest::Client::new();

    let db_path = data_dir.join("cardo.db");
    let conn = rusqlite::Connection::open(&db_path)?;
    conn.execute_batch("PRAGMA foreign_keys = OFF; DROP TABLE users;")?;
    drop(conn);

    let hub_resp = client.get(format!("{base_url}/api/hub")).send().await?;
    assert_eq!(hub_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let hub_body: Value = hub_resp.json().await?;
    assert_eq!(
        hub_body.pointer("/error/code").and_then(Value::as_str),
        Some("auth_store_unavailable")
    );

    let mcp_resp = client
        .post(format!("{base_url}/cardo/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }))
        .send()
        .await?;
    assert_eq!(mcp_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let models_resp = client.get(format!("{base_url}/v1/models")).send().await?;
    assert_eq!(models_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let models_body: Value = models_resp.json().await?;
    assert_eq!(
        models_body.pointer("/error/code").and_then(Value::as_str),
        Some("auth_store_unavailable")
    );

    let _ = shutdown_tx.send(());
    Ok(())
}

#[tokio::test]
async fn admin_read_endpoints_enforce_pat_scope_matrix_and_canonical_whitelist() -> Result<()> {
    const ADMIN_READ_ENDPOINTS: [&str; 7] = [
        "/api/hub",
        "/api/network",
        "/api/ai-connect",
        "/api/modules",
        "/api/outbound",
        "/api/update/status",
        "/api/release/status",
    ];

    let tmp = TempDir::new()?;
    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = tmp.path().join("data");
    cfg.identity.accounts.enabled = true;
    cfg.identity.accounts.require_auth = false;

    let (addr, _state, shutdown_tx) = spawn_test_server(cfg, None, None).await?;
    let base_url = format!("http://{addr}");
    let client = reqwest::Client::new();

    let session_token = register_operator(&client, &base_url).await?;

    for (name, invalid_scopes) in [
        ("empty-scopes", vec![]),
        ("blank-scopes", vec!["   "]),
        ("unknown-admin-write", vec!["admin:write"]),
        ("unknown-root", vec!["root"]),
        ("mixed-invalid", vec!["admin:read", "custom:scope"]),
    ] {
        let resp = client
            .post(format!("{base_url}/api/tokens"))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {session_token}"),
            )
            .json(&json!({
                "name": name,
                "scopes": invalid_scopes,
            }))
            .send()
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected fail-closed 400 for {name}"
        );
    }

    let models_pat = mint_pat(
        &client,
        &base_url,
        &session_token,
        "models-only",
        &["models:invoke"],
    )
    .await?;
    let mcp_read_pat = mint_pat(
        &client,
        &base_url,
        &session_token,
        "mcp-read-only",
        &["mcp:read"],
    )
    .await?;
    let admin_read_pat = mint_pat(
        &client,
        &base_url,
        &session_token,
        "admin-read",
        &["admin:read"],
    )
    .await?;
    let wildcard_pat = mint_pat(&client, &base_url, &session_token, "wildcard", &["*"]).await?;

    for endpoint in ADMIN_READ_ENDPOINTS {
        for (label, pat) in [("models:invoke", &models_pat), ("mcp:read", &mcp_read_pat)] {
            let resp = client
                .get(format!("{base_url}{endpoint}"))
                .header(reqwest::header::AUTHORIZATION, format!("Bearer {pat}"))
                .send()
                .await?;
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "{label} PAT must be rejected on {endpoint}"
            );
            let body: Value = resp.json().await?;
            assert_eq!(
                body.pointer("/error/code").and_then(Value::as_str),
                Some("insufficient_scope"),
                "expected insufficient_scope for {label} on {endpoint}"
            );
        }

        for (label, bearer) in [
            ("admin:read PAT", &admin_read_pat),
            ("wildcard PAT", &wildcard_pat),
            ("operator session", &session_token),
        ] {
            let resp = client
                .get(format!("{base_url}{endpoint}"))
                .header(reqwest::header::AUTHORIZATION, format!("Bearer {bearer}"))
                .send()
                .await?;
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "{label} must be allowed on {endpoint}"
            );
            let body: Value = resp.json().await?;
            assert_eq!(
                body.get("ok").and_then(Value::as_bool),
                Some(true),
                "expected ok=true for {label} on {endpoint}"
            );
        }
    }

    let _ = shutdown_tx.send(());
    Ok(())
}
