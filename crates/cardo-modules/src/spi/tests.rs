use super::clavis_oidc::{ClavisOidcConfig, ClavisOidcIdentityProvider};
use super::clavis_secret::{ClavisSecretConfig, ClavisSecretProvider};
use super::local_providers::LocalVaultSecretProvider;
use super::{
    MAX_SECRET_TTL_SECS, SecretProvider, SecretProviderRouter, SecretResolutionOutcome,
    clamp_ttl_secs,
};
use cardo_core::ZeroizingString;
use cardo_core::config::{ClavisLeaseMode, SecretRef, SecretRefKind};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_mock_http(
    status_line: &'static str,
    body: &'static str,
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
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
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
    // 1. Network unreachable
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

    // 2. Wrong secret / 401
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

    // 3. Revoked / 403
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

    // 4. Timeout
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

    // PKCE S256 check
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
