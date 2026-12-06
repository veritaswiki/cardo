use super::*;
use crate::vault_ref::DefaultVaultRef;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use cardo_core::config::{
    AccountsConfig, AmpJwtConfig, SecretRef, StaticBearerClient, VaultConfig,
};
use cardo_core::crypto::{
    base64url_decode, pkce_s256_challenge, sha256_hex, verify_mode_0600, write_file_0600,
};
use cardo_core::module::SlotKind;
use chrono::Utc;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use url::Url;

fn test_manifest(slot: SlotKind, caps: Vec<Capability>) -> ModuleManifest {
    ModuleManifest {
        id: format!("cardo.test.{}", slot.as_str()),
        version: "0.1.0".to_string(),
        slot,
        sha256: sha256_hex(slot.as_str().as_bytes()),
        ed25519_sig: String::new(),
        capabilities: caps,
        description: "test".to_string(),
        builtin: true,
    }
}

fn make_profile(id: &str, path: &str) -> McpProfileConfig {
    McpProfileConfig {
        id: id.to_string(),
        path: path.to_string(),
        upstream_id: "up".to_string(),
        auth_scheme: AuthSchemeRequirement::OAuth21,
        read_only: true,
        allow_tools: Vec::new(),
        deny_tools: Vec::new(),
        write_tool_prefixes: Vec::new(),
        strip_headers: Vec::new(),
        inject_headers: BTreeMap::new(),
        max_response_bytes: Some(65536),
        rate_limit_rpm: None,
        resource_name: Some(format!("Resource {id}")),
        scopes: vec!["mcp:tools".to_string(), format!("mcp:{id}")],
        unwrap_sse_json: false,
    }
}

fn encode_der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
}

fn encode_der_int(unsigned_be: &[u8], out: &mut Vec<u8>) {
    let trimmed = unsigned_be
        .iter()
        .position(|&b| b != 0)
        .map(|i| &unsigned_be[i..])
        .unwrap_or(&[0]);
    let needs_pad = (trimmed[0] & 0x80) != 0;
    out.push(0x02);
    encode_der_len(trimmed.len() + usize::from(needs_pad), out);
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
}

/// Synthetic unit-test-only 2048-bit RSA keypair assembled into PKCS#1 DER
/// at runtime (zero PEM blocks in source) for deterministic offline RS256 + JWKS testing.
fn synthetic_test_rsa_key() -> (EncodingKey, String) {
    let n = "0OnyXs-9xSsoROjNb7CgbYyc_ZLHvkDLU02XnWi3reVwJgF7H0igPcN4M0jzls7eO8NfVKO6ONLNAc9jIu4s3SvHNItKxP7atZ6zwIcbib705IMOybswemp3obwqnrO4LolQE0GBuqlNxnxryKlzuJja5Cep3ac-f-vC1oXYJ0wIR5HEVJmWk0dsxZH44X6iFr4f_5UyMMl4dHutR2mr7zO9HTkT7Lo-wdB-ws44I7qNUsevpM9QJOd7TSoTEX82ZvrW0nxZy1dtTNaww5-5FFzgIRkGGKU9PfnPFJ3MQDAcl09nVnwkMUEuiWYLvDoO2n9PLDurVjZnSKRi2VYe0w";
    let e = "AQAB";
    let d = "Tn4vzdaw3vVlpmpv0ZCj3jUwQQfWm5F9s3laR06ygJhNiEITMABaEIqyTVaSCy4DiqHP3h28GKB_XTg978BcQ-cwa_oP6C83HnkX4XUB8EG6gmcJddsqjjwVYcOwobs1rupxlyKMKwV0juhtmNGuBIQN7h5G8NxnG6oJpQ9Z1P1KjPcGSdwPiAfJ0J-Uwiu_BqcZnw8rE9HUYt6Pbns4cQoJpUcSF_OxYjzEgqH77gPtOqkafb3sUKs5JNfEyL69SeIyryXawrflHg48aMUHlzsFNue8iSoati0iFfflpPVDpLPj7lW_hVqCXLsXHOEnBNozLVU-jKPIqX0kLhscLQ";
    let p = "900lyo48UkpFl13CqoS6hbQ9UHtXV8fvgIXfMVmv61Wz4pICX2ZT6AedjEt-U-PPWh2aqWnc0H5r5MEf-rsZWxJPWlwN5kVMrQ-pi_tm4eV-iYsB8ZOfHkMRdohXiybgGElURLaJsTZUA5j6CxWBEd-45pOcVsVBEtij5agGcH8";
    let q = "2EMids4kfKuIO1GekCDjDzafhOy5YkGq7_ytqp_X4eWqORZCqZ5nCCftlXWYwV0ub_Q4RuyuyQCcOZCJb6h9LQk_gbWUb6PE9eAaQOOiG3hi_8KVMkaQpsROcVUS8i9pU4Lg30NXyo39p4ohaKSun7Y-ZnrqPSYv7_enOj3HZ60";
    let dp = "4GdsDILG7_EfdvwIogzw6FSmcrqJhkkR5nEUF8cHoCfTpJvTdVf4eYs3hlAW4O7OgDpu1p4OVk7xftFUQIO4vXA--4Kexj5KFpwowLIvKHrEOPEfoWPQNnirhwCvV8C-Bqu7wOJWzay7zcvp0VcBGQQG14xIiGBT7VMSXln7Bec";
    let dq = "oYz9KNzzesI0wYNGPQqkM9AtOAIStmixxhbusMA5Z8HF-GE9qTHwa7JQE89GLmRqdS1uAOV76CFxkrr7QBMQd10qOL4pRYCEeNxRIFor1fOHmOGFzInUMxAAPT89KPfr6XuieoX3BhQuAUL5lA85d4uPb8SwSL_HHa7WGHbgB_0";
    let qi = "q_qGI6pROZgVG53L2OPFvb-qcXQnXyg6BGFjq-kTqB2Ecdx7_VhEqVK3IIF3bxI0qrJ8Bnr08mH5mIXA90PsqWzP6akp1NpeGD9VhuQPIWjKvMHR_hQzdwuu4LS-lj0bHTWUYUcxz48f-6BX1yWAinmKjVmKaAWOSXa6GWI0EZU";

    let mut seq_body = Vec::new();
    encode_der_int(&[0], &mut seq_body); // version = 0
    for comp in [n, e, d, p, q, dp, dq, qi] {
        let bytes = base64url_decode(comp).unwrap();
        encode_der_int(&bytes, &mut seq_body);
    }
    let mut der = Vec::new();
    der.push(0x30); // SEQUENCE
    encode_der_len(seq_body.len(), &mut der);
    der.extend_from_slice(&seq_body);

    let jwks = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "kid": "test-rsa-key-1",
            "use": "sig",
            "alg": "RS256",
            "n": n,
            "e": e,
        }]
    })
    .to_string();

    (EncodingKey::from_rsa_der(&der), jwks)
}

fn extract_hidden_input(html: &str, name: &str) -> String {
    let needle = format!("name=\"{name}\" value=\"");
    let start = html.find(&needle).expect("hidden input missing") + needle.len();
    let rest = &html[start..];
    let end = rest.find('"').expect("closing quote missing");
    rest[..end].to_string()
}

#[tokio::test(flavor = "current_thread")]
async fn oauth21_full_pkce_dcr_refresh_rotation_and_rfc8707_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let pass_file = dir.path().join("pass.key");
    let jwt_file = dir.path().join("jwt.key");
    let csrf_file = dir.path().join("csrf.key");
    let admin_file = dir.path().join("admin.key");
    let bearer_file = dir.path().join("bearer.key");
    write_file_0600(&pass_file, b"owner-test-passphrase-01").unwrap();
    write_file_0600(&jwt_file, b"oauth-jwt-hmac-test-secret-0123456789").unwrap();
    write_file_0600(&csrf_file, b"oauth-csrf-hmac-test-secret-0123456789").unwrap();
    write_file_0600(&admin_file, b"admin-secret-token-001").unwrap();
    write_file_0600(&bearer_file, b"static-client-bearer-001").unwrap();

    let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
        test_manifest(
            SlotKind::VaultRef,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        VaultConfig::default(),
    ));

    let cfg = IdentityConfig {
        admin_session_secret: Some(SecretRef::new(format!("file:{}", admin_file.display()))),
        admin_bearer_token: Some(SecretRef::new(format!("file:{}", admin_file.display()))),
        probe_hmac_secret: None,
        probe_replay_window_secs: 300,
        amp_jwt: Some(AmpJwtConfig {
            enabled: true,
            issuer: "https://auth.example.com/workload-identity".to_string(),
            jwks_url: "https://auth.example.com/workload-identity/jwks.json".to_string(),
            audience: "https://mem.cardo.example".to_string(),
            allowed_subjects: vec!["user_example_01".to_string()],
            required_token_use: Some("mcp".to_string()),
            proxy_url: None,
            clock_skew_secs: 30,
        }),
        oauth21: Some(OAuth21Config {
            enabled: true,
            public_base_url: "https://mem.cardo.example".to_string(),
            passphrase_ref: SecretRef::new(format!("file:{}", pass_file.display())),
            jwt_secret_ref: SecretRef::new(format!("file:{}", jwt_file.display())),
            csrf_secret_ref: SecretRef::new(format!("file:{}", csrf_file.display())),
            static_client_id: None,
            static_client_secret_ref: None,
            allowed_scopes: vec![
                "mcp:tools".to_string(),
                "mcp:nmem".to_string(),
                "mcp:ov".to_string(),
            ],
            access_token_ttl_secs: 3600,
            refresh_token_ttl_days: 30,
            state_file: PathBuf::from("./data/oauth-state.json"),
        }),
        static_bearers: vec![StaticBearerClient {
            id: "cli-reader".to_string(),
            token_ref: SecretRef::new(format!("file:{}", bearer_file.display())),
            scopes: vec!["mcp:tools".to_string()],
            allowed_routes: vec!["/mcp/nmem/ro".to_string()],
        }],
        accounts: AccountsConfig::default(),
    };

    let profiles = vec![
        make_profile("nmem", "/mcp/nmem/ro"),
        make_profile("ov", "/mcp/ov/ro"),
    ];
    let id = DefaultIdentity::new(
        test_manifest(
            SlotKind::Identity,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        cfg,
        profiles,
        dir.path().to_path_buf(),
        vault,
    );

    let empty_hdrs = BTreeMap::new();

    // 1. RFC 8414 & RFC 9728 metadata
    let as_meta = id
        .handle_oauth_endpoint(
            "GET",
            "/.well-known/oauth-authorization-server",
            None,
            &empty_hdrs,
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(as_meta.status, 200);
    let as_json: serde_json::Value = serde_json::from_str(&as_meta.body).unwrap();
    assert_eq!(as_json["issuer"], "https://mem.cardo.example");
    assert_eq!(
        as_json["code_challenge_methods_supported"],
        serde_json::json!(["S256"])
    );

    let pr_meta = id
        .handle_oauth_endpoint(
            "GET",
            "/.well-known/oauth-protected-resource/mcp/nmem/ro",
            None,
            &empty_hdrs,
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pr_meta.status, 200);
    let pr_json: serde_json::Value = serde_json::from_str(&pr_meta.body).unwrap();
    assert_eq!(pr_json["resource"], "https://mem.cardo.example/mcp/nmem/ro");
    assert_eq!(
        pr_json["authorization_servers"],
        serde_json::json!(["https://mem.cardo.example"])
    );

    // Unknown subpath returns 404
    let unknown_pr = id
        .handle_oauth_endpoint(
            "GET",
            "/.well-known/oauth-protected-resource/mcp/does-not-exist",
            None,
            &empty_hdrs,
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unknown_pr.status, 404);

    // 2. RFC 7591 Dynamic Client Registration
    let dcr_body = serde_json::json!({
        "client_name": "Test Agent Client",
        "redirect_uris": ["http://127.0.0.1:8765/callback"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();
    let dcr_resp = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/register",
            None,
            &empty_hdrs,
            dcr_body.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dcr_resp.status, 201);
    let dcr_json: serde_json::Value = serde_json::from_str(&dcr_resp.body).unwrap();
    let client_id = dcr_json["client_id"].as_str().unwrap().to_string();

    // State file persisted under data_dir/oauth-state.json with 0600 mode
    let state_path = dir.path().join("oauth-state.json");
    assert!(state_path.exists());
    verify_mode_0600(&state_path).unwrap();

    // 3. GET /oauth/authorize with PKCE S256 & RFC 8707 resource A
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-test-verifier";
    let challenge = pkce_s256_challenge(verifier);
    let resource_a = "https://mem.cardo.example/mcp/nmem/ro";
    let resource_b = "https://mem.cardo.example/mcp/ov/ro";
    let qs = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", "http://127.0.0.1:8765/callback")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", "st-123")
        .append_pair("scope", "mcp:tools mcp:nmem")
        .append_pair("resource", resource_a)
        .finish();

    let consent = id
        .handle_oauth_endpoint("GET", "/oauth/authorize", Some(&qs), &empty_hdrs, &[])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(consent.status, 200);
    let csrf = extract_hidden_input(&consent.body, "csrf_token");

    // Wrong passphrase -> 403
    let bad_post = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf_token", &csrf)
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", "http://127.0.0.1:8765/callback")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", "st-123")
        .append_pair("scope", "mcp:tools mcp:nmem")
        .append_pair("resource", resource_a)
        .append_pair("passphrase", "wrong-pass")
        .append_pair("decision", "approve")
        .finish();
    let form_hdrs = BTreeMap::from([(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )]);
    let bad_authz = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/authorize",
            None,
            &form_hdrs,
            bad_post.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bad_authz.status, 403);

    // Correct passphrase -> 302 redirect with code, state, and RFC 9207 iss
    let good_post = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf_token", &csrf)
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", "http://127.0.0.1:8765/callback")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", "st-123")
        .append_pair("scope", "mcp:tools mcp:nmem")
        .append_pair("resource", resource_a)
        .append_pair("passphrase", "owner-test-passphrase-01")
        .append_pair("decision", "approve")
        .finish();
    let ok_authz = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/authorize",
            None,
            &form_hdrs,
            good_post.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ok_authz.status, 302);
    let loc = ok_authz.headers.get("location").unwrap();
    let loc_url = Url::parse(loc).unwrap();
    let qp: BTreeMap<String, String> = loc_url.query_pairs().into_owned().collect();
    assert_eq!(qp.get("state").map(String::as_str), Some("st-123"));
    assert_eq!(
        qp.get("iss").map(String::as_str),
        Some("https://mem.cardo.example")
    );
    let code = qp.get("code").unwrap().clone();

    // 4. POST /oauth/token with PKCE S256
    let token_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("client_id", &client_id)
        .append_pair("code", &code)
        .append_pair("redirect_uri", "http://127.0.0.1:8765/callback")
        .append_pair("code_verifier", verifier)
        .append_pair("resource", resource_a)
        .finish();
    let tok_resp = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/token",
            None,
            &form_hdrs,
            token_form.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tok_resp.status, 200);
    let tok_json: serde_json::Value = serde_json::from_str(&tok_resp.body).unwrap();
    let access_1 = tok_json["access_token"].as_str().unwrap().to_string();
    let refresh_1 = tok_json["refresh_token"].as_str().unwrap().to_string();

    // Single-use auth code replay rejected
    let replay_code = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/token",
            None,
            &form_hdrs,
            token_form.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replay_code.status, 400);

    // 5. Strict RFC 8707 resource isolation: token for resource A passes on A, fails 401 on B!
    let auth_a = id
        .authenticate(&AuthRequest {
            method: "POST".to_string(),
            path: "/mcp/nmem/ro".to_string(),
            authorization: Some(format!("Bearer {access_1}")),
            headers: BTreeMap::new(),
            required_scheme: Some(AuthSchemeRequirement::OAuth21),
            resource_uri: Some(resource_a.to_string()),
        })
        .await
        .unwrap();
    assert_eq!(auth_a.scheme, AuthScheme::OAuth21);
    assert_eq!(auth_a.audience.as_deref(), Some(resource_a));

    let err_b = id
        .authenticate(&AuthRequest {
            method: "POST".to_string(),
            path: "/mcp/ov/ro".to_string(),
            authorization: Some(format!("Bearer {access_1}")),
            headers: BTreeMap::new(),
            required_scheme: Some(AuthSchemeRequirement::OAuth21),
            resource_uri: Some(resource_b.to_string()),
        })
        .await
        .unwrap_err();
    assert_eq!(err_b.http_status(), 401);
    assert!(
        err_b
            .www_authenticate()
            .unwrap()
            .contains("resource_metadata=\"https://mem.cardo.example/.well-known/oauth-protected-resource/mcp/ov/ro\"")
    );

    // 6. Strict single-use refresh_token rotation + reuse revocation
    let refresh_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("client_id", &client_id)
        .append_pair("refresh_token", &refresh_1)
        .finish();
    let rot_resp = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/token",
            None,
            &form_hdrs,
            refresh_form.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rot_resp.status, 200);
    let rot_json: serde_json::Value = serde_json::from_str(&rot_resp.body).unwrap();
    let access_2 = rot_json["access_token"].as_str().unwrap().to_string();
    let refresh_2 = rot_json["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(refresh_2, refresh_1);
    assert_ne!(access_2, access_1);

    // Replaying old refresh_1 MUST fail 400 invalid_grant AND revoke the family!
    let reuse_resp = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/token",
            None,
            &form_hdrs,
            refresh_form.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reuse_resp.status, 400);

    // Because refresh_1 reuse revoked the token family, access_2 is now invalid too!
    let revoked_check = id
        .authenticate(&AuthRequest {
            method: "POST".to_string(),
            path: "/mcp/nmem/ro".to_string(),
            authorization: Some(format!("Bearer {access_2}")),
            headers: BTreeMap::new(),
            required_scheme: Some(AuthSchemeRequirement::OAuth21),
            resource_uri: Some(resource_a.to_string()),
        })
        .await;
    assert!(revoked_check.is_err());

    // 7. Amp JWT RS256 + injected JWKS + Dual 401 Isolation
    let (rsa_enc, jwks_json) = synthetic_test_rsa_key();
    id.inject_amp_jwks_json(&jwks_json).unwrap();

    let now = Utc::now().timestamp() as u64;
    let claims = serde_json::json!({
        "iss": "https://auth.example.com/workload-identity",
        "sub": "svc-amp",
        "user_id": "user_example_01",
        "aud": "https://mem.cardo.example",
        "token_use": "mcp",
        "iat": now - 5,
        "exp": now + 300,
    });
    let mut hdr = Header::new(Algorithm::RS256);
    hdr.kid = Some("test-rsa-key-1".to_string());
    let amp_jwt = encode(&hdr, &claims, &rsa_enc).unwrap();

    let amp_principal = id
        .authenticate(&AuthRequest {
            method: "POST".to_string(),
            path: "/mcp/nmem/ro".to_string(),
            authorization: Some(format!("Bearer {amp_jwt}")),
            headers: BTreeMap::new(),
            required_scheme: Some(AuthSchemeRequirement::AmpJwt),
            resource_uri: None,
        })
        .await
        .unwrap();
    assert_eq!(amp_principal.scheme, AuthScheme::AmpJwt);
    assert_eq!(amp_principal.subject, "user_example_01");

    // Dual 401 isolation: Amp JWT rejected on oauth21 endpoint, static bearer rejected on admin
    let cross_err = id
        .authenticate(&AuthRequest {
            method: "POST".to_string(),
            path: "/mcp/ov/ro".to_string(),
            authorization: Some(format!("Bearer {amp_jwt}")),
            headers: BTreeMap::new(),
            required_scheme: Some(AuthSchemeRequirement::OAuth21),
            resource_uri: Some(resource_b.to_string()),
        })
        .await
        .unwrap_err();
    assert_eq!(cross_err.http_status(), 401);

    // 8. Static Bearer route ACL + Admin Bearer isolation
    let sb_ok = id
        .authenticate(&AuthRequest {
            method: "POST".to_string(),
            path: "/mcp/nmem/ro".to_string(),
            authorization: Some("Bearer static-client-bearer-001".to_string()),
            headers: BTreeMap::new(),
            required_scheme: Some(AuthSchemeRequirement::StaticBearer),
            resource_uri: None,
        })
        .await
        .unwrap();
    assert_eq!(sb_ok.scheme, AuthScheme::StaticBearer);

    let sb_forbidden = id
        .authenticate(&AuthRequest {
            method: "POST".to_string(),
            path: "/mcp/ov/ro".to_string(),
            authorization: Some("Bearer static-client-bearer-001".to_string()),
            headers: BTreeMap::new(),
            required_scheme: Some(AuthSchemeRequirement::StaticBearer),
            resource_uri: None,
        })
        .await
        .unwrap_err();
    assert_eq!(sb_forbidden.http_status(), 403);

    let admin_ok = id
        .authenticate(&AuthRequest {
            method: "POST".to_string(),
            path: "/cardo/mcp".to_string(),
            authorization: Some("Bearer admin-secret-token-001".to_string()),
            headers: BTreeMap::new(),
            required_scheme: Some(AuthSchemeRequirement::AdminBearer),
            resource_uri: None,
        })
        .await
        .unwrap();
    assert_eq!(admin_ok.scheme, AuthScheme::AdminSession);

    let non_admin_err = id
        .authenticate(&AuthRequest {
            method: "POST".to_string(),
            path: "/cardo/mcp".to_string(),
            authorization: Some("Bearer static-client-bearer-001".to_string()),
            headers: BTreeMap::new(),
            required_scheme: Some(AuthSchemeRequirement::AdminBearer),
            resource_uri: None,
        })
        .await
        .unwrap_err();
    assert_eq!(non_admin_err.http_status(), 401);

    // 9. Admin session via X-Cardo-Session and Cookie
    let sess_ok = id
        .authenticate(&AuthRequest {
            method: "GET".to_string(),
            path: "/api/hub".to_string(),
            authorization: None,
            headers: BTreeMap::from([(
                "Cookie".to_string(),
                "cardo_session=admin-secret-token-001".to_string(),
            )]),
            required_scheme: Some(AuthSchemeRequirement::AdminSession),
            resource_uri: None,
        })
        .await
        .unwrap();
    assert_eq!(sess_ok.scheme, AuthScheme::AdminSession);

    // 10. Amp JWT negative checks: wrong audience, wrong token_use, disallowed subject, HS256 downgrade
    let bad_aud_claims = serde_json::json!({
        "iss": "https://auth.example.com/workload-identity",
        "sub": "user_example_01",
        "aud": "https://other.cardo.example",
        "token_use": "mcp",
        "iat": now - 5,
        "exp": now + 300,
    });
    let bad_aud_jwt = encode(&hdr, &bad_aud_claims, &rsa_enc).unwrap();
    assert_eq!(
        id.authenticate(&AuthRequest {
            method: "POST".to_string(),
            path: "/mcp/nmem/ro".to_string(),
            authorization: Some(format!("Bearer {bad_aud_jwt}")),
            headers: BTreeMap::new(),
            required_scheme: Some(AuthSchemeRequirement::AmpJwt),
            resource_uri: None,
        })
        .await
        .unwrap_err()
        .http_status(),
        401
    );

    let wrong_sub_claims = serde_json::json!({
        "iss": "https://auth.example.com/workload-identity",
        "sub": "user_unauthorized_99",
        "aud": "https://mem.cardo.example",
        "token_use": "mcp",
        "iat": now - 5,
        "exp": now + 300,
    });
    let wrong_sub_jwt = encode(&hdr, &wrong_sub_claims, &rsa_enc).unwrap();
    assert_eq!(
        id.authenticate(&AuthRequest {
            method: "POST".to_string(),
            path: "/mcp/nmem/ro".to_string(),
            authorization: Some(format!("Bearer {wrong_sub_jwt}")),
            headers: BTreeMap::new(),
            required_scheme: Some(AuthSchemeRequirement::AmpJwt),
            resource_uri: None,
        })
        .await
        .unwrap_err()
        .http_status(),
        403
    );

    let hs256_jwt = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(b"attacker-hmac-key"),
    )
    .unwrap();
    assert_eq!(
        id.authenticate(&AuthRequest {
            method: "POST".to_string(),
            path: "/mcp/nmem/ro".to_string(),
            authorization: Some(format!("Bearer {hs256_jwt}")),
            headers: BTreeMap::new(),
            required_scheme: Some(AuthSchemeRequirement::AmpJwt),
            resource_uri: None,
        })
        .await
        .unwrap_err()
        .http_status(),
        401
    );

    // 11. OAuth 2.1 negative checks: RFC 8414 subpath, tampered CSRF (403), deny decision (302 access_denied),
    //     and confidential DCR client with client_secret_basic + wrong PKCE verifier (400).
    let as_sub = id
        .handle_oauth_endpoint(
            "GET",
            "/.well-known/oauth-authorization-server/mcp/nmem/ro",
            None,
            &empty_hdrs,
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(as_sub.status, 200);

    let bad_csrf_post = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf_token", "forged.signature")
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", "http://127.0.0.1:8765/callback")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", "st-csrf")
        .append_pair("resource", resource_a)
        .append_pair("passphrase", "owner-test-passphrase-01")
        .append_pair("decision", "approve")
        .finish();
    let csrf_resp = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/authorize",
            None,
            &form_hdrs,
            bad_csrf_post.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(csrf_resp.status, 403);

    let deny_post = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf_token", &csrf)
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", "http://127.0.0.1:8765/callback")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", "st-123")
        .append_pair("scope", "mcp:tools mcp:nmem")
        .append_pair("resource", resource_a)
        .append_pair("decision", "deny")
        .finish();
    let deny_resp = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/authorize",
            None,
            &form_hdrs,
            deny_post.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(deny_resp.status, 302);
    assert!(
        deny_resp
            .headers
            .get("location")
            .unwrap()
            .contains("error=access_denied")
    );

    let conf_dcr_body = serde_json::json!({
        "client_name": "Confidential Client",
        "redirect_uris": ["https://client.example.com/cb"],
        "token_endpoint_auth_method": "client_secret_basic"
    })
    .to_string();
    let conf_dcr = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/register",
            None,
            &empty_hdrs,
            conf_dcr_body.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conf_dcr.status, 201);
    let conf_json: serde_json::Value = serde_json::from_str(&conf_dcr.body).unwrap();
    let conf_id = conf_json["client_id"].as_str().unwrap();
    let conf_sec = conf_json["client_secret"].as_str().unwrap();

    let conf_authz = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", conf_id)
        .append_pair("redirect_uri", "https://client.example.com/cb")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("passphrase", "owner-test-passphrase-01")
        .append_pair("decision", "approve")
        .finish();
    let conf_redir = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/authorize",
            None,
            &form_hdrs,
            conf_authz.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conf_redir.status, 302);
    let conf_url = Url::parse(conf_redir.headers.get("location").unwrap()).unwrap();
    let conf_code = conf_url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let basic_auth = BASE64_STD.encode(format!("{conf_id}:{conf_sec}"));
    let basic_hdrs = BTreeMap::from([
        ("authorization".to_string(), format!("Basic {basic_auth}")),
        (
            "content-type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ),
    ]);
    let bad_pkce_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &conf_code)
        .append_pair("redirect_uri", "https://client.example.com/cb")
        .append_pair(
            "code_verifier",
            "wrong-verifier-value-that-is-at-least-43-characters-long",
        )
        .finish();
    let bad_pkce_resp = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/token",
            None,
            &basic_hdrs,
            bad_pkce_form.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bad_pkce_resp.status, 400);
}

#[test]
fn oauth_state_store_prunes_expired_tokens_dead_families_and_enforces_caps() {
    use oauth_store::{AccessTokenRecord, MAX_ACCESS_TOKENS, RefreshTokenRecord};

    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("oauth-state.json");
    let mut store = OAuthStateStore::new(state_path.clone());
    let now_ms = Utc::now().timestamp_millis();

    // Seed expired & active access/refresh tokens + rotated refresh hashes for live & dead families
    store.state.access_tokens.insert(
        "expired_at".to_string(),
        AccessTokenRecord {
            client_id: "c1".to_string(),
            subject: "owner".to_string(),
            scope: "mcp:tools".to_string(),
            resource: "https://mem.cardo.example".to_string(),
            family_id: "fam_dead".to_string(),
            issued_at_ms: now_ms - 10_000,
            expires_at_ms: now_ms - 1,
        },
    );
    store.state.access_tokens.insert(
        "live_at".to_string(),
        AccessTokenRecord {
            client_id: "c1".to_string(),
            subject: "owner".to_string(),
            scope: "mcp:tools".to_string(),
            resource: "https://mem.cardo.example".to_string(),
            family_id: "fam_live".to_string(),
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 60_000,
        },
    );
    store.state.refresh_tokens.insert(
        "expired_rt".to_string(),
        RefreshTokenRecord {
            client_id: "c1".to_string(),
            subject: "owner".to_string(),
            scope: "mcp:tools".to_string(),
            resource: "https://mem.cardo.example".to_string(),
            family_id: "fam_dead".to_string(),
            issued_at_ms: now_ms - 10_000,
            expires_at_ms: now_ms - 1,
        },
    );
    store.state.refresh_tokens.insert(
        "live_rt".to_string(),
        RefreshTokenRecord {
            client_id: "c1".to_string(),
            subject: "owner".to_string(),
            scope: "mcp:tools".to_string(),
            resource: "https://mem.cardo.example".to_string(),
            family_id: "fam_live".to_string(),
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 60_000,
        },
    );
    store
        .state
        .rotated_refresh_hashes
        .insert("rot_dead".to_string(), "fam_dead".to_string());
    store
        .state
        .rotated_refresh_hashes
        .insert("rot_live".to_string(), "fam_live".to_string());

    assert!(store.prune_expired(now_ms));
    assert!(!store.state.access_tokens.contains_key("expired_at"));
    assert!(store.state.access_tokens.contains_key("live_at"));
    assert!(!store.state.refresh_tokens.contains_key("expired_rt"));
    assert!(store.state.refresh_tokens.contains_key("live_rt"));
    assert!(!store.state.rotated_refresh_hashes.contains_key("rot_dead"));
    assert!(store.state.rotated_refresh_hashes.contains_key("rot_live"));

    // Verify hard upper cap on access_tokens evicts earliest-expiring entries
    for i in 0..(MAX_ACCESS_TOKENS + 5) {
        store.state.access_tokens.insert(
            format!("cap_at_{i:05}"),
            AccessTokenRecord {
                client_id: "c1".to_string(),
                subject: "owner".to_string(),
                scope: "mcp:tools".to_string(),
                resource: "https://mem.cardo.example".to_string(),
                family_id: "fam_live".to_string(),
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + 1_000 + (i as i64),
            },
        );
    }
    store.save(now_ms).unwrap();
    assert_eq!(store.state.access_tokens.len(), MAX_ACCESS_TOKENS);
    verify_mode_0600(&state_path).unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_oauth_authorize_post_returns_http_400_not_err() {
    let dir = tempfile::tempdir().unwrap();
    let pass_file = dir.path().join("passphrase.secret");
    let jwt_file = dir.path().join("jwt.secret");
    let csrf_file = dir.path().join("csrf.secret");
    write_file_0600(&pass_file, b"owner-test-passphrase-01").unwrap();
    write_file_0600(&jwt_file, b"0123456789abcdef0123456789abcdef").unwrap();
    write_file_0600(&csrf_file, b"fedcba9876543210fedcba9876543210").unwrap();

    let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
        test_manifest(
            SlotKind::VaultRef,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        VaultConfig::default(),
    ));
    let cfg = IdentityConfig {
        admin_session_secret: None,
        admin_bearer_token: None,
        probe_hmac_secret: None,
        probe_replay_window_secs: 300,
        amp_jwt: None,
        oauth21: Some(OAuth21Config {
            enabled: true,
            public_base_url: "https://mem.cardo.example".to_string(),
            passphrase_ref: SecretRef::new(format!("file:{}", pass_file.display())),
            jwt_secret_ref: SecretRef::new(format!("file:{}", jwt_file.display())),
            csrf_secret_ref: SecretRef::new(format!("file:{}", csrf_file.display())),
            static_client_id: None,
            static_client_secret_ref: None,
            allowed_scopes: vec!["mcp:tools".to_string()],
            access_token_ttl_secs: 3600,
            refresh_token_ttl_days: 30,
            state_file: PathBuf::from("./data/oauth-state.json"),
        }),
        static_bearers: Vec::new(),
        accounts: AccountsConfig::default(),
    };

    let id = DefaultIdentity::new(
        test_manifest(
            SlotKind::Identity,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        cfg,
        vec![make_profile("nmem", "/mcp/nmem/ro")],
        dir.path().to_path_buf(),
        vault,
    );

    let json_hdrs = BTreeMap::from([("content-type".to_string(), "application/json".to_string())]);
    let bad_json = id
        .handle_oauth_endpoint("POST", "/oauth/authorize", None, &json_hdrs, b"{invalid")
        .await
        .expect("malformed JSON POST /oauth/authorize must return Ok(400), never Err")
        .expect("expected OAuth response");
    assert_eq!(bad_json.status, 400);

    let form_hdrs = BTreeMap::from([(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )]);
    let bad_utf8 = id
        .handle_oauth_endpoint("POST", "/oauth/authorize", None, &form_hdrs, &[0xff, 0xfe])
        .await
        .expect("non-UTF8 POST /oauth/authorize must return Ok(400), never Err")
        .expect("expected OAuth response");
    assert_eq!(bad_utf8.status, 400);
}

fn build_w4_oauth_identity(dir: &std::path::Path, passphrase: &str) -> DefaultIdentity {
    let pass_file = dir.join("oauth.pass");
    let jwt_file = dir.join("jwt.key");
    let csrf_file = dir.join("csrf.key");
    write_file_0600(&pass_file, format!("{passphrase}\n").as_bytes()).unwrap();
    write_file_0600(&jwt_file, b"0123456789abcdef0123456789abcdef").unwrap();
    write_file_0600(&csrf_file, b"fedcba9876543210fedcba9876543210").unwrap();

    let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
        test_manifest(
            SlotKind::VaultRef,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        VaultConfig::default(),
    ));
    let cfg = IdentityConfig {
        admin_session_secret: None,
        admin_bearer_token: None,
        probe_hmac_secret: None,
        probe_replay_window_secs: 300,
        amp_jwt: None,
        oauth21: Some(OAuth21Config {
            enabled: true,
            public_base_url: "https://mem.cardo.example".to_string(),
            passphrase_ref: SecretRef::new(format!("file:{}", pass_file.display())),
            jwt_secret_ref: SecretRef::new(format!("file:{}", jwt_file.display())),
            csrf_secret_ref: SecretRef::new(format!("file:{}", csrf_file.display())),
            static_client_id: None,
            static_client_secret_ref: None,
            allowed_scopes: vec!["mcp:tools".to_string(), "mcp:nmem".to_string()],
            access_token_ttl_secs: 3600,
            refresh_token_ttl_days: 7,
            state_file: PathBuf::from("oauth-state.json"),
        }),
        static_bearers: Vec::new(),
        accounts: AccountsConfig::default(),
    };
    DefaultIdentity::new(
        test_manifest(
            SlotKind::Identity,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        cfg,
        vec![
            make_profile("nmem", "/mcp/nmem/ro"),
            make_profile("ov", "/mcp/ov/ro"),
        ],
        dir.to_path_buf(),
        vault,
    )
}

async fn issue_test_oauth_pair(
    id: &DefaultIdentity,
    client_name: &str,
    resource: &str,
    passphrase: &str,
) -> (String, String, String) {
    let empty_hdrs = BTreeMap::new();
    let form_hdrs = BTreeMap::from([(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )]);

    let dcr_body = serde_json::json!({
        "client_name": client_name,
        "redirect_uris": ["http://127.0.0.1:8765/callback"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();
    let dcr_resp = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/register",
            None,
            &empty_hdrs,
            dcr_body.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dcr_resp.status, 201);
    let dcr_json: serde_json::Value = serde_json::from_str(&dcr_resp.body).unwrap();
    let client_id = dcr_json["client_id"].as_str().unwrap().to_string();

    let verifier = "wave4-verifier-0123456789abcdefghijklmnopqrstuvwxyz-ABCDEFGHIJ";
    let challenge = pkce_s256_challenge(verifier);
    let qs = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", "http://127.0.0.1:8765/callback")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", "st-w4")
        .append_pair("scope", "mcp:tools mcp:nmem")
        .append_pair("resource", resource)
        .finish();
    let consent = id
        .handle_oauth_endpoint("GET", "/oauth/authorize", Some(&qs), &empty_hdrs, &[])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(consent.status, 200);
    let csrf = extract_hidden_input(&consent.body, "csrf_token");

    let approve_post = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf_token", &csrf)
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", "http://127.0.0.1:8765/callback")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", "st-w4")
        .append_pair("scope", "mcp:tools mcp:nmem")
        .append_pair("resource", resource)
        .append_pair("passphrase", passphrase)
        .append_pair("decision", "approve")
        .finish();
    let redir = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/authorize",
            None,
            &form_hdrs,
            approve_post.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(redir.status, 302);
    let loc = redir
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .map(|(_, v)| v.clone())
        .unwrap();
    let parsed_loc = url::Url::parse(&loc).unwrap();
    let code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();

    let tok_post = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("client_id", &client_id)
        .append_pair("code", &code)
        .append_pair("redirect_uri", "http://127.0.0.1:8765/callback")
        .append_pair("code_verifier", verifier)
        .append_pair("resource", resource)
        .finish();
    let tok_resp = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/token",
            None,
            &form_hdrs,
            tok_post.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tok_resp.status, 200);
    let tok_json: serde_json::Value = serde_json::from_str(&tok_resp.body).unwrap();
    let access = tok_json["access_token"].as_str().unwrap().to_string();
    let refresh = tok_json["refresh_token"].as_str().unwrap().to_string();
    assert!(!access.is_empty() && !refresh.is_empty());
    (client_id, access, refresh)
}

#[tokio::test]
async fn oauth_cross_client_and_cross_resource_refresh_is_rejected_without_corrupting_owner() {
    let dir = tempfile::tempdir().unwrap();
    let id = build_w4_oauth_identity(dir.path(), "w4-oauth-pass");

    let resource_a = "https://mem.cardo.example/mcp/nmem/ro";
    let resource_b = "https://mem.cardo.example/mcp/ov/ro";
    let (client_a, _access_a, refresh_a) =
        issue_test_oauth_pair(&id, "Client A", resource_a, "w4-oauth-pass").await;
    let (client_b, _access_b, _refresh_b) =
        issue_test_oauth_pair(&id, "Client B", resource_b, "w4-oauth-pass").await;
    assert_ne!(client_a, client_b);

    let form_hdrs = BTreeMap::from([(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )]);

    // 1. Cross-client refresh attempt by Client B using Client A's refresh token must fail closed.
    let hijack_post = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("client_id", &client_b)
        .append_pair("refresh_token", &refresh_a)
        .finish();
    let hijack_resp = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/token",
            None,
            &form_hdrs,
            hijack_post.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hijack_resp.status, 400);
    assert!(hijack_resp.body.contains("invalid_grant"));

    // 2. Cross-resource (RFC 8707) refresh attempt by Client A targeting resource B must fail closed.
    let cross_res_post = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("client_id", &client_a)
        .append_pair("refresh_token", &refresh_a)
        .append_pair("resource", resource_b)
        .finish();
    let cross_res_resp = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/token",
            None,
            &form_hdrs,
            cross_res_post.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cross_res_resp.status, 400);
    assert!(cross_res_resp.body.contains("invalid_target"));

    // 3. Legitimate Client A refresh token was NOT destroyed by Client B's probe and still works.
    let legit_post = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("client_id", &client_a)
        .append_pair("refresh_token", &refresh_a)
        .append_pair("resource", resource_a)
        .finish();
    let legit_resp = id
        .handle_oauth_endpoint(
            "POST",
            "/oauth/token",
            None,
            &form_hdrs,
            legit_post.as_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        legit_resp.status, 200,
        "owner refresh token must remain intact after rejected cross-client probe"
    );
}

#[tokio::test]
async fn concurrent_refresh_token_rotation_allows_exactly_one_winner_and_revokes_family_on_race() {
    let dir = tempfile::tempdir().unwrap();
    let id = Arc::new(build_w4_oauth_identity(dir.path(), "w4-race-pass"));

    let resource_a = "https://mem.cardo.example/mcp/nmem/ro";
    let (client_id, _access, refresh) =
        issue_test_oauth_pair(&id, "Race Client", resource_a, "w4-race-pass").await;

    let form_hdrs = BTreeMap::from([(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )]);
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("client_id", &client_id)
        .append_pair("refresh_token", &refresh)
        .append_pair("resource", resource_a)
        .finish();

    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let id_c = Arc::clone(&id);
        let hdrs_c = form_hdrs.clone();
        let body_c = body.clone();
        let b_c = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            b_c.wait().await;
            id_c.handle_oauth_endpoint("POST", "/oauth/token", None, &hdrs_c, body_c.as_bytes())
                .await
                .unwrap()
                .unwrap()
        }));
    }

    let mut winners = Vec::new();
    let mut rejected = 0usize;
    for h in handles {
        let resp = h.await.unwrap();
        if resp.status == 200 {
            let j: serde_json::Value = serde_json::from_str(&resp.body).unwrap();
            winners.push(j["access_token"].as_str().unwrap().to_string());
        } else {
            assert_eq!(resp.status, 400);
            assert!(resp.body.contains("invalid_grant"));
            rejected += 1;
        }
    }

    assert_eq!(winners.len(), 1, "exactly one concurrent refresher may win");
    assert_eq!(rejected, 7, "all 7 concurrent losers must be rejected");

    let winner_access = &winners[0];
    let auth_res = id
        .authenticate(&AuthRequest {
            method: "POST".to_string(),
            path: "/mcp/nmem/ro".to_string(),
            authorization: Some(format!("Bearer {winner_access}")),
            headers: BTreeMap::new(),
            required_scheme: Some(AuthSchemeRequirement::OAuth21),
            resource_uri: Some(resource_a.to_string()),
        })
        .await;
    assert!(
        auth_res.is_err(),
        "winner access token must be revoked after concurrent refresh replay detection"
    );
}
