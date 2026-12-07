use super::clavis_oidc::{ClavisOidcConfig, ClavisOidcIdentityProvider};
use super::clavis_secret::{ClavisSecretConfig, ClavisSecretProvider};
use super::local_providers::LocalVaultSecretProvider;
use super::{
    IdentityProvider, MAX_SECRET_TTL_SECS, SecretProvider, SecretProviderRouter,
    SecretResolutionOutcome, clamp_ttl_secs,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cardo_core::ZeroizingString;
use cardo_core::config::{ClavisLeaseMode, SecretRef, SecretRefKind};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_mock_http(
    status_line: &'static str,
    body: &'static str,
    delay_ms: u64,
) -> (String, Arc<Mutex<Vec<String>>>) {
    spawn_mock_http_owned(
        status_line.to_string(),
        Vec::new(),
        body.to_string(),
        delay_ms,
    )
    .await
}

async fn spawn_mock_http_owned(
    status_line: String,
    extra_headers: Vec<(String, String)>,
    body: String,
    delay_ms: u64,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let paths = Arc::new(Mutex::new(Vec::new()));
    let paths_clone = Arc::clone(&paths);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let paths_inner = Arc::clone(&paths_clone);
            let status_line_inner = status_line.clone();
            let extra_headers_inner = extra_headers.clone();
            let body_inner = body.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if let Some(first_line) = req.lines().next()
                    && let Ok(mut guard) = paths_inner.lock()
                {
                    guard.push(first_line.to_string());
                }
                if delay_ms > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                }
                let mut extra = String::new();
                for (k, v) in &extra_headers_inner {
                    extra.push_str(&format!("{k}: {v}\r\n"));
                }
                let resp = format!(
                    "HTTP/1.1 {status_line_inner}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body_inner}",
                    body_inner.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), paths)
}

#[test]
fn parses_frozen_uris_and_rejects_ws_secret() {
    assert_eq!(
        SecretRef::new("clavis://openai/api_key?mode=proxy")
            .parse_kind()
            .expect("clavis"),
        SecretRefKind::Clavis {
            service: "openai",
            cred: "api_key",
            mode: ClavisLeaseMode::Proxy,
        }
    );
    assert_eq!(
        SecretRef::new("op://Private/OpenAI/credential")
            .parse_kind()
            .expect("op"),
        SecretRefKind::OnePassword {
            reference: "Private/OpenAI/credential",
        }
    );
    assert_eq!(
        SecretRef::new("bw://openai-item/password")
            .parse_kind()
            .expect("bw"),
        SecretRefKind::Bitwarden {
            reference: "openai-item/password",
        }
    );
    assert_eq!(
        SecretRef::new("vault:///tmp/secret")
            .parse_kind()
            .expect("vault"),
        SecretRefKind::Vault {
            path: "/tmp/secret"
        }
    );
    assert!(SecretRef::new("ws_secret:team/key").parse_kind().is_err());
    assert_eq!(clamp_ttl_secs(9999).as_secs(), MAX_SECRET_TTL_SECS);
    assert_eq!(
        format!("{:?}", ZeroizingString::new("topsecret")),
        "[REDACTED]"
    );
}

#[tokio::test]
async fn clavis_provider_uses_v1_gateway_paths_and_handles_202_and_hot_swap() {
    let (base_url, paths) =
        spawn_mock_http("200 OK", r#"{"secret":"leased-val-1","ttl_seconds":60}"#, 0).await;
    let clavis = Arc::new(
        ClavisSecretProvider::new(ClavisSecretConfig {
            base_url: base_url.clone(),
            agent_token: ZeroizingString::new("agent-tok"),
            ttl_secs: 120,
            timeout_secs: 5,
        })
        .expect("provider"),
    );
    let fallback = Arc::new(LocalVaultSecretProvider::new(true));
    let router = SecretProviderRouter::new(fallback.clone(), fallback);
    assert_eq!(router.active_provider_id(), "local-vault");

    router.hot_swap(clavis.clone()).await.expect("hot_swap");
    assert_eq!(router.active_provider_id(), "clavis-secret");

    let res = router
        .resolve(&SecretRef::new("clavis://anthropic/key?mode=lease"))
        .await
        .expect("resolve");
    assert_eq!(
        res,
        SecretResolutionOutcome::Resolved(ZeroizingString::new("leased-val-1"))
    );

    let recorded = paths.lock().expect("lock").clone();
    assert!(
        recorded
            .iter()
            .any(|l| l.contains("/api/v1/gateway/agent/status"))
    );
    assert!(recorded.iter().any(|l| l.contains("/api/v1/gateway/lease")));

    let (pending_url, _) = spawn_mock_http(
        "202 Accepted",
        r#"{"approval_id":"apr_123","status":"pending_approval"}"#,
        0,
    )
    .await;
    let pending_provider = ClavisSecretProvider::new(ClavisSecretConfig {
        base_url: pending_url,
        agent_token: ZeroizingString::new("agent-tok"),
        ttl_secs: 60,
        timeout_secs: 5,
    })
    .expect("pending provider");
    let pending_out = pending_provider
        .resolve_secret(&SecretRef::new("clavis://openai/key?mode=proxy"))
        .await
        .expect("202 outcome");
    assert_eq!(
        pending_out,
        SecretResolutionOutcome::PendingApproval {
            approval_id: "apr_123".to_string(),
            message: "pending_approval".to_string(),
        }
    );
}

#[tokio::test]
async fn clavis_provider_fails_closed_on_network_401_403_and_timeout() {
    let net_err = ClavisSecretProvider::new(ClavisSecretConfig {
        base_url: "http://127.0.0.1:1".to_string(),
        agent_token: ZeroizingString::new("tok"),
        ttl_secs: 60,
        timeout_secs: 1,
    })
    .expect("net");
    assert!(
        net_err
            .resolve_secret(&SecretRef::new("clavis://svc/cred"))
            .await
            .is_err()
    );

    let (u401, _) = spawn_mock_http("401 Unauthorized", r#"{"error":"unauthorized"}"#, 0).await;
    let p401 = ClavisSecretProvider::new(ClavisSecretConfig {
        base_url: u401,
        agent_token: ZeroizingString::new("bad"),
        ttl_secs: 60,
        timeout_secs: 2,
    })
    .expect("401");
    assert!(
        p401.resolve_secret(&SecretRef::new("clavis://svc/cred"))
            .await
            .is_err()
    );

    let (u403, _) = spawn_mock_http("403 Forbidden", r#"{"error":"revoked"}"#, 0).await;
    let p403 = ClavisSecretProvider::new(ClavisSecretConfig {
        base_url: u403,
        agent_token: ZeroizingString::new("revoked"),
        ttl_secs: 60,
        timeout_secs: 2,
    })
    .expect("403");
    assert!(
        p403.resolve_secret(&SecretRef::new("clavis://svc/cred"))
            .await
            .is_err()
    );

    let (u_slow, _) = spawn_mock_http("200 OK", r#"{"secret":"late"}"#, 1500).await;
    let p_slow = ClavisSecretProvider::new(ClavisSecretConfig {
        base_url: u_slow,
        agent_token: ZeroizingString::new("tok"),
        ttl_secs: 60,
        timeout_secs: 1,
    })
    .expect("slow");
    assert!(
        p_slow
            .resolve_secret(&SecretRef::new("clavis://svc/cred"))
            .await
            .is_err()
    );

    let challenge = ClavisOidcIdentityProvider::pkce_s256_challenge(
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    )
    .expect("pkce");
    assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    let _oidc = ClavisOidcIdentityProvider::new(ClavisOidcConfig {
        issuer_url: "https://clavis.example.com".to_string(),
        audience: "cardo".to_string(),
        timeout_secs: 5,
    })
    .expect("oidc");
}

#[test]
fn providers_reject_invalid_urls_and_pkce_bounds() {
    let metadata_ip = Ipv4Addr::new(169, 254, 169, 254);
    let bad_urls = [
        "http://clavis.example.com".to_string(),
        format!("http://{metadata_ip}"),
        "https://user:pass@example.com".to_string(),
        "http://user@127.0.0.1:8080".to_string(),
        "https://clavis.example.com/#frag".to_string(),
        "ftp://clavis.example.com".to_string(),
        "not-a-url".to_string(),
    ];
    for bad_url in bad_urls {
        assert!(
            ClavisOidcIdentityProvider::new(ClavisOidcConfig {
                issuer_url: bad_url.clone(),
                audience: "cardo".to_string(),
                timeout_secs: 5,
            })
            .is_err()
        );
        assert!(
            ClavisSecretProvider::new(ClavisSecretConfig {
                base_url: bad_url,
                agent_token: ZeroizingString::new("tok"),
                ttl_secs: 60,
                timeout_secs: 5,
            })
            .is_err()
        );
    }

    let too_short = "a".repeat(42);
    let too_long = "a".repeat(129);
    let invalid_chars = format!("{}!@#$", "a".repeat(40));
    let max_valid = "a".repeat(128);
    assert!(ClavisOidcIdentityProvider::pkce_s256_challenge(&too_short).is_err());
    assert!(ClavisOidcIdentityProvider::pkce_s256_challenge(&too_long).is_err());
    assert!(ClavisOidcIdentityProvider::pkce_s256_challenge(&invalid_chars).is_err());
    assert!(ClavisOidcIdentityProvider::pkce_s256_challenge(&max_valid).is_ok());

    let https_oidc = ClavisOidcIdentityProvider::new(ClavisOidcConfig {
        issuer_url: "https://clavis.example.com".to_string(),
        audience: "cardo".to_string(),
        timeout_secs: 5,
    })
    .expect("https oidc");
    assert!(
        https_oidc
            .validate_jwks_uri("https://clavis.example.com/oauth/jwks")
            .is_ok()
    );
    let bad_jwks_urls = [
        "http://clavis.example.com/oauth/jwks".to_string(),
        "https://user:pass@example.com/oauth/jwks".to_string(),
        "https://clavis.example.com/oauth/jwks#frag".to_string(),
        format!("https://{metadata_ip}/latest/meta-data/"),
        format!("https://[::ffff:{metadata_ip}]/oauth/jwks"),
        "https://[fd00:ec2::254]/oauth/jwks".to_string(),
        "https://10.0.0.1/oauth/jwks".to_string(),
        "https://100.64.0.1/oauth/jwks".to_string(),
        "https://127.0.0.1/oauth/jwks".to_string(),
        "https://[::1]/oauth/jwks".to_string(),
        "https://localhost/oauth/jwks".to_string(),
        "https://sub.localhost/oauth/jwks".to_string(),
        "https://metadata.google.internal/computeMetadata/v1/".to_string(),
        "https://metadata.goog/oauth/jwks".to_string(),
        "https://service.internal/oauth/jwks".to_string(),
        "https://printer.local/oauth/jwks".to_string(),
    ];
    for bad_jwks in bad_jwks_urls {
        assert!(https_oidc.validate_jwks_uri(&bad_jwks).is_err());
    }
}

#[tokio::test]
async fn oidc_discover_rejects_issuer_mismatch_ssrf_redirects_and_oversized_body() {
    let metadata_ip = Ipv4Addr::new(169, 254, 169, 254);
    let (mismatch_url, _) = spawn_mock_http_owned(
        "200 OK".to_string(),
        Vec::new(),
        r#"{"issuer":"https://evil.example.com","jwks_uri":"http://127.0.0.1:9999/jwks"}"#
            .to_string(),
        0,
    )
    .await;
    let oidc_mismatch = ClavisOidcIdentityProvider::new(ClavisOidcConfig {
        issuer_url: mismatch_url,
        audience: "cardo".to_string(),
        timeout_secs: 5,
    })
    .expect("mismatch");
    assert!(oidc_mismatch.discover().await.is_err());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let ssrf_issuer = format!("http://{addr}");
    let ssrf_body = format!(
        r#"{{"issuer":"{ssrf_issuer}","jwks_uri":"http://{metadata_ip}/latest/meta-data/"}}"#
    );
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ssrf_body}",
                ssrf_body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    let oidc_ssrf = ClavisOidcIdentityProvider::new(ClavisOidcConfig {
        issuer_url: ssrf_issuer,
        audience: "cardo".to_string(),
        timeout_secs: 5,
    })
    .expect("ssrf");
    assert!(oidc_ssrf.discover().await.is_err());

    let cred_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let cred_addr = cred_listener.local_addr().expect("addr");
    let cred_issuer = format!("http://{cred_addr}");
    let cred_body = format!(
        r#"{{"issuer":"{cred_issuer}","jwks_uri":"http://user:pass@127.0.0.1:8080/jwks"}}"#
    );
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = cred_listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cred_body}",
                cred_body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    let oidc_cred = ClavisOidcIdentityProvider::new(ClavisOidcConfig {
        issuer_url: cred_issuer,
        audience: "cardo".to_string(),
        timeout_secs: 5,
    })
    .expect("cred");
    assert!(oidc_cred.discover().await.is_err());

    let (redir_url, _) = spawn_mock_http_owned(
        "302 Found".to_string(),
        vec![("Location".to_string(), format!("http://{metadata_ip}/"))],
        String::new(),
        0,
    )
    .await;
    let oidc_redir = ClavisOidcIdentityProvider::new(ClavisOidcConfig {
        issuer_url: redir_url.clone(),
        audience: "cardo".to_string(),
        timeout_secs: 5,
    })
    .expect("redir");
    assert!(oidc_redir.discover().await.is_err());

    let secret_redir = ClavisSecretProvider::new(ClavisSecretConfig {
        base_url: redir_url,
        agent_token: ZeroizingString::new("agent-tok"),
        ttl_secs: 60,
        timeout_secs: 5,
    })
    .expect("secret redir");
    assert!(
        secret_redir
            .resolve_secret(&SecretRef::new("clavis://svc/cred"))
            .await
            .is_err()
    );

    let big_pad = "x".repeat(256 * 1024 + 64);
    let big_body = format!(r#"{{"secret":"{big_pad}","ttl_seconds":60}}"#);
    let (big_url, _) = spawn_mock_http_owned("200 OK".to_string(), Vec::new(), big_body, 0).await;
    let oidc_big = ClavisOidcIdentityProvider::new(ClavisOidcConfig {
        issuer_url: big_url.clone(),
        audience: "cardo".to_string(),
        timeout_secs: 5,
    })
    .expect("big oidc");
    assert!(oidc_big.discover().await.is_err());

    let secret_big = ClavisSecretProvider::new(ClavisSecretConfig {
        base_url: big_url,
        agent_token: ZeroizingString::new("agent-tok"),
        ttl_secs: 60,
        timeout_secs: 5,
    })
    .expect("big secret");
    assert!(
        secret_big
            .resolve_secret(&SecretRef::new("clavis://svc/cred"))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn clavis_secret_check_approval_status_rejects_path_injection_and_accepts_valid() {
    let (base_url, paths) = spawn_mock_http("200 OK", r#"{"status":"approved"}"#, 0).await;
    let provider = ClavisSecretProvider::new(ClavisSecretConfig {
        base_url,
        agent_token: ZeroizingString::new("agent-tok"),
        ttl_secs: 60,
        timeout_secs: 5,
    })
    .expect("provider");

    let too_long_id = "a".repeat(129);
    for bad_id in [
        "",
        "../admin",
        "apr_1/status",
        "apr_1?foo=bar",
        "apr_1#frag",
        "apr 1",
        too_long_id.as_str(),
    ] {
        assert!(provider.check_approval_status(bad_id).await.is_err());
    }
    assert!(paths.lock().expect("lock").is_empty());

    let status = provider
        .check_approval_status("apr_valid-123")
        .await
        .expect("valid approval status");
    assert_eq!(status, "approved");
}

#[tokio::test]
async fn oidc_verify_bearer_jwt_rejects_disallowed_alg_and_jwk_use_or_alg_mismatch() {
    let jwks_body = r#"{"keys":[{"kty":"RSA","kid":"enc-key","use":"enc","alg":"RS256","n":"AQAB","e":"AQAB"},{"kty":"RSA","kid":"mismatch-key","use":"sig","alg":"ES256","n":"AQAB","e":"AQAB"}]}"#;
    let (jwks_url, _) = spawn_mock_http("200 OK", jwks_body, 0).await;
    let oidc = ClavisOidcIdentityProvider::new(ClavisOidcConfig {
        issuer_url: jwks_url,
        audience: "cardo".to_string(),
        timeout_secs: 5,
    })
    .expect("oidc");

    let make_fake_jwt = |header_json: &str| {
        let h = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
        let p = URL_SAFE_NO_PAD.encode(br#"{"sub":"u1","email":"dev@example.com"}"#);
        let s = URL_SAFE_NO_PAD.encode(b"sig");
        format!("{h}.{p}.{s}")
    };

    let hs256_tok = make_fake_jwt(r#"{"alg":"HS256","kid":"enc-key","typ":"JWT"}"#);
    let hs256_err = oidc
        .verify_bearer_jwt(&hs256_tok)
        .await
        .expect_err("hs256 rejected");
    assert!(hs256_err.to_string().contains("unsupported JWT algorithm"));

    let enc_tok = make_fake_jwt(r#"{"alg":"RS256","kid":"enc-key","typ":"JWT"}"#);
    let enc_err = oidc
        .verify_bearer_jwt(&enc_tok)
        .await
        .expect_err("enc jwk rejected");
    assert!(enc_err.to_string().contains("public_key_use"));

    let mismatch_tok = make_fake_jwt(r#"{"alg":"RS256","kid":"mismatch-key","typ":"JWT"}"#);
    let mismatch_err = oidc
        .verify_bearer_jwt(&mismatch_tok)
        .await
        .expect_err("alg mismatch rejected");
    assert!(mismatch_err.to_string().contains("key_algorithm"));
}
