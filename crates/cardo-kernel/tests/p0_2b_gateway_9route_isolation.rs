//! P0-2b: Cardo 9-Route MCP Gateway Cutover & Permission Isolation Benchmark.
//!
//! Spawns isolated ephemeral `127.0.0.1:0` listeners (zero touch to `:18080`
//! or `:18088`), dynamically generates all bearer tokens and an ephemeral
//! RSA-2048 keypair at runtime (zero static secret literals), and verifies:
//!   1. `mcp:nmem` / `agy` static tokens on `/gemini/patch-verify/mcp`
//!      (`patch:verify`) strictly return `403 insufficient_scope` (plus full
//!      9-route unauthenticated `401` and cross-scope fail-closed isolation).
//!   2. `/gemini/nmem/mcp` & `/agy/nmem/mcp` unwrap single-frame SSE into JSON.
//!   3. `OPTIONS` CORS preflight returns `204` across all 9 gateway routes.
//!   4. Prompt-Cache tool definition ordering & system prefix byte invariance.
//!   5. Valid unscoped RS256 `AmpJwt` returns `200`; tampered or wrong `aud`
//!      returns `401`; explicit mismatched `scope` returns `403`.

use anyhow::{Context, Result, bail};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use cardo_core::config::{
    AiPipeConfig, AiUpstreamConfig, AmpJwtConfig, AuthSchemeRequirement, CardoConfig,
    IdentityConfig, McpProfileConfig, OAuth21Config, SecretRef, ServerConfig, StaticBearerClient,
    UpstreamAuthMode,
};
use cardo_core::crypto::{base64url_encode, random_base64url, write_file_0600};
use cardo_core::exec::run_cmd_with_allowlist;
use cardo_core::model::EndpointKind;
use cardo_kernel::spawn_test_server;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const ALL_NINE_ROUTES: [&str; 9] = [
    "/mcp",
    "/mcp/nmem",
    "/mcp/ov",
    "/mcp/memory",
    "/gemini/nmem/mcp",
    "/agy/nmem/mcp",
    "/gemini/patch-verify/mcp",
    "/gemini/memory/mcp",
    "/mcp/oauth",
];

const AMP_ISSUER: &str = "https://auth.cardo.example/workload-identity";
const AMP_AUDIENCE: &str = "https://mem.cardo.example";
const AMP_SUBJECT: &str = "operator_p02b_001";
const AMP_KID: &str = "p02b-ephemeral-k1";
const SYSTEM_PREFIX_SENTINEL: &str = "CARDO-PROMPT-CACHE-PREFIX-V1::DETERMINISTIC";

struct EphemeralRsaSigner {
    key_path: PathBuf,
    jwks_json: String,
    scratch_dir: PathBuf,
}

impl EphemeralRsaSigner {
    async fn generate(dir: &Path) -> Result<Self> {
        let key_path = dir.join("ephemeral-rsa.key");
        let key_str = key_path.to_str().context("non-UTF-8 tempdir path")?;
        let gen_res = run_cmd_with_allowlist(
            "openssl",
            &["genrsa", "-out", key_str, "2048"],
            None,
            15,
            &["openssl"],
        )
        .await?;
        if gen_res.status_code != 0 {
            bail!("openssl genrsa failed: {}", gen_res.stderr);
        }
        let mod_out = run_cmd_with_allowlist(
            "openssl",
            &["rsa", "-in", key_str, "-noout", "-modulus"],
            None,
            10,
            &["openssl"],
        )
        .await?;
        if mod_out.status_code != 0 {
            bail!("openssl rsa -modulus failed: {}", mod_out.stderr);
        }
        let hex_mod = mod_out
            .stdout
            .trim()
            .strip_prefix("Modulus=")
            .context("unexpected openssl modulus output")?;
        let n_b64 = base64url_encode(&hex::decode(hex_mod).context("invalid hex modulus")?);
        let jwks_json = serde_json::to_string(&json!({
            "keys": [{
                "kty": "RSA", "kid": AMP_KID, "alg": "RS256",
                "use": "sig", "n": n_b64, "e": "AQAB"
            }]
        }))?;
        Ok(Self {
            key_path,
            jwks_json,
            scratch_dir: dir.to_path_buf(),
        })
    }

    async fn sign_jwt(&self, claims: &Value) -> Result<String> {
        let hdr = serde_json::to_vec(&json!({"alg": "RS256", "typ": "JWT", "kid": AMP_KID}))?;
        let signing_input = format!(
            "{}.{}",
            base64url_encode(&hdr),
            base64url_encode(&serde_json::to_vec(claims)?)
        );
        let tag = random_base64url(8);
        let in_path = self.scratch_dir.join(format!("jwt-in-{tag}.txt"));
        let sig_path = self.scratch_dir.join(format!("jwt-sig-{tag}.bin"));
        tokio::fs::write(&in_path, signing_input.as_bytes()).await?;
        let key_str = self.key_path.to_str().context("key path UTF-8")?;
        let in_str = in_path.to_str().context("in path UTF-8")?;
        let sig_str = sig_path.to_str().context("sig path UTF-8")?;
        let res = run_cmd_with_allowlist(
            "openssl",
            &["dgst", "-sha256", "-sign", key_str, "-out", sig_str, in_str],
            None,
            10,
            &["openssl"],
        )
        .await?;
        if res.status_code != 0 {
            bail!("openssl dgst -sign failed: {}", res.stderr);
        }
        let sig_bytes = tokio::fs::read(&sig_path).await?;
        let _ = tokio::fs::remove_file(&in_path).await;
        let _ = tokio::fs::remove_file(&sig_path).await;
        Ok(format!("{signing_input}.{}", base64url_encode(&sig_bytes)))
    }
}

#[derive(Clone, Default)]
struct MockUpstreamState {
    recorded_bodies: Arc<Mutex<Vec<Vec<u8>>>>,
}

async fn mock_mcp_upstream(
    State(state): State<MockUpstreamState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    state.recorded_bodies.lock().await.push(body.to_vec());
    let mode = headers
        .get("x-p02b-mode")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if mode == "sse" {
        let sse_body = concat!(
            "event: message\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"ok\":true,\"transport\":\"sse-unwrapped\",\"items\":[\"alpha\",\"beta\"]}}\n\n"
        );
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")],
            sse_body,
        )
            .into_response();
    }
    let parsed: Option<Value> = serde_json::from_slice(&body).ok();
    let method = parsed
        .as_ref()
        .and_then(|v| v.get("method"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if method == "tools/list" {
        return (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "system_prefix": SYSTEM_PREFIX_SENTINEL,
                    "tools": [
                        { "name": "z_memory_search", "description": "Search memory graph" },
                        { "name": "a_memory_read", "description": "Read memory node" },
                        { "name": "m_memory_delete", "description": "Delete memory node" },
                        { "name": "b_memory_list", "description": "List memory spaces" }
                    ]
                }
            })),
        )
            .into_response();
    }
    let req_id = parsed
        .as_ref()
        .and_then(|v| v.get("id"))
        .cloned()
        .unwrap_or_else(|| json!(1));
    (
        StatusCode::OK,
        Json(json!({ "jsonrpc": "2.0", "id": req_id, "result": { "ok": true } })),
    )
        .into_response()
}

async fn spawn_mock_upstream() -> Result<(SocketAddr, MockUpstreamState)> {
    let state = MockUpstreamState::default();
    let app = Router::new()
        .route("/mcp", post(mock_mcp_upstream))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((addr, state))
}

async fn spawn_mock_jwks(jwks_json: String) -> Result<SocketAddr> {
    let payload = Arc::new(jwks_json);
    let app = Router::new().route(
        "/jwks.json",
        get(move || {
            let body = (*payload).clone();
            async move {
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    body,
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(addr)
}

fn write_runtime_secret(dir: &Path, name: &str, prefix: &str) -> Result<(String, SecretRef)> {
    let token = format!("{prefix}-{}", random_base64url(24));
    let path = dir.join(format!("{name}.secret"));
    write_file_0600(&path, token.as_bytes())?;
    Ok((token, SecretRef::new(format!("file:{}", path.display()))))
}

struct BenchTokens {
    nmem: String,
    agy: String,
    patch_verify: String,
    memory: String,
}

fn mk_prof(
    id: &str,
    path: &str,
    auth_scheme: AuthSchemeRequirement,
    scope: &str,
    read_only: bool,
    unwrap_sse_json: bool,
) -> McpProfileConfig {
    McpProfileConfig {
        id: id.to_string(),
        path: path.to_string(),
        upstream_id: "mock-mcp-upstream".to_string(),
        auth_scheme,
        read_only,
        allow_tools: vec![
            "z_memory_search".to_string(),
            "a_memory_read".to_string(),
            "b_memory_list".to_string(),
        ],
        deny_tools: vec!["m_memory_delete".to_string()],
        write_tool_prefixes: vec!["delete_".to_string(), "write_".to_string()],
        strip_headers: vec!["x-nmem-space-protocol".to_string()],
        inject_headers: BTreeMap::new(),
        max_response_bytes: Some(262_144),
        rate_limit_rpm: None,
        resource_name: Some(format!("P0-2b Route ({id})")),
        scopes: vec![scope.to_string()],
        unwrap_sse_json,
    }
}

fn build_nine_route_config(
    tmp: &Path,
    upstream_addr: SocketAddr,
    jwks_addr: SocketAddr,
) -> Result<(CardoConfig, BenchTokens)> {
    let (_, admin_ref) = write_runtime_secret(tmp, "admin", "adm")?;
    let (_, probe_ref) = write_runtime_secret(tmp, "probe", "prb")?;
    let (_, oauth_pass_ref) = write_runtime_secret(tmp, "oauth-pass", "opass")?;
    let (_, oauth_jwt_ref) = write_runtime_secret(tmp, "oauth-jwt", "ojwt")?;
    let (_, oauth_csrf_ref) = write_runtime_secret(tmp, "oauth-csrf", "ocsrf")?;
    let (nmem, nmem_ref) = write_runtime_secret(tmp, "nmem", "nmem")?;
    let (agy, agy_ref) = write_runtime_secret(tmp, "agy", "agy")?;
    let (patch_verify, patch_ref) = write_runtime_secret(tmp, "patch-verify", "pv")?;
    let (memory, memory_ref) = write_runtime_secret(tmp, "memory", "mem")?;

    use AuthSchemeRequirement as A;
    let cfg = CardoConfig {
        server: ServerConfig {
            bind_host: "127.0.0.1".to_string(),
            port: 18990,
            data_dir: tmp.join("data"),
            ..ServerConfig::default()
        },
        identity: IdentityConfig {
            admin_session_secret: Some(admin_ref.clone()),
            admin_bearer_token: Some(admin_ref),
            probe_hmac_secret: Some(probe_ref),
            amp_jwt: Some(AmpJwtConfig {
                enabled: true,
                issuer: AMP_ISSUER.to_string(),
                jwks_url: format!("http://{jwks_addr}/jwks.json"),
                audience: AMP_AUDIENCE.to_string(),
                allowed_subjects: vec![AMP_SUBJECT.to_string()],
                required_token_use: Some("mcp".to_string()),
                proxy_url: None,
                clock_skew_secs: 30,
            }),
            oauth21: Some(OAuth21Config {
                enabled: true,
                public_base_url: AMP_AUDIENCE.to_string(),
                passphrase_ref: oauth_pass_ref,
                jwt_secret_ref: oauth_jwt_ref,
                csrf_secret_ref: oauth_csrf_ref,
                static_client_id: None,
                static_client_secret_ref: None,
                allowed_scopes: vec!["mcp:tools".to_string(), "mcp:nmem".to_string()],
                access_token_ttl_secs: 3600,
                refresh_token_ttl_days: 7,
                state_file: tmp.join("data/oauth-state.json"),
            }),
            static_bearers: [
                ("client-nmem", nmem_ref, "mcp:nmem"),
                ("client-agy", agy_ref, "agy"),
                ("client-patch-verify", patch_ref, "patch:verify"),
                ("client-memory", memory_ref, "mcp:memory"),
            ]
            .into_iter()
            .map(|(id, token_ref, scope)| StaticBearerClient {
                id: id.to_string(),
                token_ref,
                scopes: vec![scope.to_string()],
                allowed_routes: Vec::new(),
            })
            .collect(),
            ..IdentityConfig::default()
        },
        ai_pipe: AiPipeConfig {
            upstreams: vec![AiUpstreamConfig {
                id: "mock-mcp-upstream".to_string(),
                kind: EndpointKind::McpUpstream,
                url: format!("http://{upstream_addr}/mcp"),
                auth_mode: UpstreamAuthMode::None,
                auth_header: None,
                auth_secret_ref: None,
                disable_keepalive: true,
                timeout_secs: 15,
            }],
            mcp_profiles: vec![
                mk_prof("amp-mcp", "/mcp", A::AmpJwt, "mcp:tools", true, false),
                mk_prof("amp-nmem", "/mcp/nmem", A::AmpJwt, "mcp:nmem", true, false),
                mk_prof("amp-ov", "/mcp/ov", A::AmpJwt, "mcp:ov", true, false),
                mk_prof(
                    "amp-mem",
                    "/mcp/memory",
                    A::AmpJwt,
                    "mcp:memory",
                    true,
                    false,
                ),
                mk_prof(
                    "g-nmem",
                    "/gemini/nmem/mcp",
                    A::StaticBearer,
                    "mcp:nmem",
                    true,
                    true,
                ),
                mk_prof(
                    "a-nmem",
                    "/agy/nmem/mcp",
                    A::StaticBearer,
                    "agy",
                    true,
                    true,
                ),
                mk_prof(
                    "g-pv",
                    "/gemini/patch-verify/mcp",
                    A::StaticBearer,
                    "patch:verify",
                    false,
                    true,
                ),
                mk_prof(
                    "g-mem",
                    "/gemini/memory/mcp",
                    A::StaticBearer,
                    "mcp:memory",
                    true,
                    true,
                ),
                mk_prof(
                    "oauth-mcp",
                    "/mcp/oauth",
                    A::OAuth21,
                    "mcp:tools",
                    true,
                    false,
                ),
            ],
            model_aliases: Vec::new(),
        },
        ..CardoConfig::default()
    };

    Ok((
        cfg,
        BenchTokens {
            nmem,
            agy,
            patch_verify,
            memory,
        },
    ))
}

struct BenchClient {
    base: String,
    http: reqwest::Client,
}

impl BenchClient {
    async fn post(&self, route: &str, tok: Option<&str>, body: &[u8]) -> Result<reqwest::Response> {
        let mut req = self
            .http
            .post(format!("{}{route}", self.base))
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.to_vec());
        if let Some(t) = tok {
            req = req.bearer_auth(t);
        }
        Ok(req.send().await?)
    }

    async fn post_sse(&self, route: &str, tok: &str, body: &[u8]) -> Result<reqwest::Response> {
        Ok(self
            .http
            .post(format!("{}{route}", self.base))
            .bearer_auth(tok)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-p02b-mode", "sse")
            .body(body.to_vec())
            .send()
            .await?)
    }
}

#[tokio::test]
async fn p0_2b_nine_route_gateway_isolation_and_protocol_bench() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let signer = EphemeralRsaSigner::generate(tmp.path()).await?;
    let (upstream_addr, upstream_state) = spawn_mock_upstream().await?;
    let jwks_addr = spawn_mock_jwks(signer.jwks_json.clone()).await?;
    let (cfg, tokens) = build_nine_route_config(tmp.path(), upstream_addr, jwks_addr)?;
    assert_eq!(cfg.ai_pipe.mcp_profiles.len(), ALL_NINE_ROUTES.len());

    let (cardo_addr, _state, shutdown_tx) = spawn_test_server(cfg, None, None).await?;
    let cli = BenchClient {
        base: format!("http://{cardo_addr}"),
        http: reqwest::Client::builder().no_proxy().build()?,
    };
    let ping = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}
    }))?;

    // 1. All 9 routes reject unauthenticated requests with 401.
    for route in ALL_NINE_ROUTES {
        let resp = cli.post(route, None, &ping).await?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "unauth {route}");
    }

    // 2. Scope isolation: mcp:nmem & agy -> /gemini/patch-verify/mcp return 403 insufficient_scope.
    for (label, tok) in [("mcp:nmem", &tokens.nmem), ("agy", &tokens.agy)] {
        let resp = cli
            .post("/gemini/patch-verify/mcp", Some(tok), &ping)
            .await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{label} -> pv");
        let body = resp.text().await?;
        assert!(body.contains("insufficient_scope"), "{label}: {body}");
    }

    let pv_ok = cli
        .post(
            "/gemini/patch-verify/mcp",
            Some(&tokens.patch_verify),
            &ping,
        )
        .await?;
    assert_eq!(pv_ok.status(), StatusCode::OK);
    let pv_cross = cli
        .post("/gemini/nmem/mcp", Some(&tokens.patch_verify), &ping)
        .await?;
    assert_eq!(pv_cross.status(), StatusCode::FORBIDDEN);
    assert!(pv_cross.text().await?.contains("insufficient_scope"));
    let memory_ok = cli
        .post("/gemini/memory/mcp", Some(&tokens.memory), &ping)
        .await?;
    assert_eq!(memory_ok.status(), StatusCode::OK);

    // 3. Single-frame SSE -> JSON unwrapping on /gemini/nmem/mcp & /agy/nmem/mcp.
    for (route, tok) in [
        ("/gemini/nmem/mcp", &tokens.nmem),
        ("/agy/nmem/mcp", &tokens.agy),
    ] {
        let resp = cli.post_sse(route, tok, &ping).await?;
        assert_eq!(resp.status(), StatusCode::OK, "SSE unwrap on {route}");
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.contains("application/json"), "ct on {route}: {ct}");
        let unwrapped: Value = resp.json().await?;
        assert_eq!(unwrapped["result"]["transport"], "sse-unwrapped");
        assert_eq!(unwrapped["result"]["ok"], true);
    }

    // 4. OPTIONS CORS preflight returns 204 across all 9 routes.
    for route in ALL_NINE_ROUTES {
        let resp = cli
            .http
            .request(reqwest::Method::OPTIONS, format!("{}{route}", cli.base))
            .header(header::ORIGIN, "https://client.cardo.example")
            .send()
            .await?;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT, "OPTIONS {route}");
        let hdr = |k| {
            resp.headers()
                .get(k)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
        };
        assert_eq!(
            hdr(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            "https://client.cardo.example"
        );
        assert!(hdr(header::ACCESS_CONTROL_ALLOW_METHODS).contains("POST"));
        assert!(hdr(header::ACCESS_CONTROL_ALLOW_METHODS).contains("OPTIONS"));
        assert!(hdr(header::ACCESS_CONTROL_ALLOW_HEADERS).contains("Authorization"));
        assert!(hdr(header::ACCESS_CONTROL_ALLOW_HEADERS).contains("Mcp-Session-Id"));
        assert_eq!(hdr(header::ACCESS_CONTROL_MAX_AGE), "600");
        assert_eq!(hdr(header::VARY), "Origin");
    }

    // 5. Prompt-Cache byte-order preservation: tool order, system prefix, and raw request bytes.
    let tools_list_raw = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"system_prefix":"CARDO-PROMPT-CACHE-PREFIX-V1::DETERMINISTIC","z_key":1,"a_key":2}}"#;
    upstream_state.recorded_bodies.lock().await.clear();

    let r1 = cli
        .post("/gemini/nmem/mcp", Some(&tokens.nmem), tools_list_raw)
        .await?;
    assert_eq!(r1.status(), StatusCode::OK);
    let r1_bytes = r1.bytes().await?;
    let r2 = cli
        .post("/gemini/nmem/mcp", Some(&tokens.nmem), tools_list_raw)
        .await?;
    assert_eq!(r2.status(), StatusCode::OK);
    let r2_bytes = r2.bytes().await?;

    assert_eq!(r1_bytes, r2_bytes, "repeated tools/list must match bytes");
    let parsed_list: Value = serde_json::from_slice(&r1_bytes)?;
    assert_eq!(
        parsed_list["result"]["system_prefix"],
        SYSTEM_PREFIX_SENTINEL
    );
    let tool_names: Vec<&str> = parsed_list["result"]["tools"]
        .as_array()
        .context("tools array missing")?
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    assert_eq!(
        tool_names,
        vec!["z_memory_search", "a_memory_read", "b_memory_list"]
    );
    let recorded = upstream_state.recorded_bodies.lock().await;
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].as_slice(), tools_list_raw);
    assert_eq!(recorded[1].as_slice(), tools_list_raw);
    drop(recorded);

    // 6. RS256 AmpJwt: valid unscoped -> 200; tampered or wrong aud -> 401; wrong scope -> 403.
    let now = chrono::Utc::now().timestamp() as u64;
    let valid_jwt = signer
        .sign_jwt(&json!({
            "iss": AMP_ISSUER, "sub": AMP_SUBJECT, "aud": AMP_AUDIENCE,
            "iat": now.saturating_sub(5), "exp": now + 300, "token_use": "mcp"
        }))
        .await?;
    for amp_route in ["/mcp", "/mcp/nmem", "/mcp/ov", "/mcp/memory"] {
        let resp = cli.post(amp_route, Some(&valid_jwt), &ping).await?;
        assert_eq!(resp.status(), StatusCode::OK, "AmpJwt on {amp_route}");
    }

    let mut tampered = valid_jwt.clone();
    let flip = if tampered.ends_with('A') { 'B' } else { 'A' };
    tampered.pop();
    tampered.push(flip);
    let tampered_resp = cli.post("/mcp", Some(&tampered), &ping).await?;
    assert_eq!(tampered_resp.status(), StatusCode::UNAUTHORIZED);

    let wrong_aud_jwt = signer
        .sign_jwt(&json!({
            "iss": AMP_ISSUER, "sub": AMP_SUBJECT, "aud": "https://wrong-aud.cardo.example",
            "iat": now.saturating_sub(5), "exp": now + 300, "token_use": "mcp"
        }))
        .await?;
    let wrong_aud_resp = cli.post("/mcp", Some(&wrong_aud_jwt), &ping).await?;
    assert_eq!(wrong_aud_resp.status(), StatusCode::UNAUTHORIZED);

    let wrong_scope_jwt = signer
        .sign_jwt(&json!({
            "iss": AMP_ISSUER, "sub": AMP_SUBJECT, "aud": AMP_AUDIENCE,
            "iat": now.saturating_sub(5), "exp": now + 300, "token_use": "mcp",
            "scope": "mcp:ov"
        }))
        .await?;
    let wrong_scope_resp = cli.post("/mcp/nmem", Some(&wrong_scope_jwt), &ping).await?;
    assert_eq!(wrong_scope_resp.status(), StatusCode::FORBIDDEN);
    assert!(
        wrong_scope_resp
            .text()
            .await?
            .contains("insufficient_scope")
    );

    let _ = shutdown_tx.send(());
    Ok(())
}
