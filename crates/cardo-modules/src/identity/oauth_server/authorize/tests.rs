use super::super::{AuthorizeParams, AuthorizeValidation, is_allowed_redirect_uri};
use crate::identity::{DefaultIdentity, MAX_OAUTH_BODY_BYTES};
use anyhow::Result;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use cardo_core::config::{IdentityConfig, OAuth21Config, SecretRef};
use cardo_core::crypto::{base64url_encode, hmac_sha256_b64url, sha256_hex};
use cardo_core::module::{ModuleManifest, SlotHealth, SlotKind, VaultRefSlot};
use chrono::Utc;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use url::Url;

struct StaticVault(ModuleManifest);

impl VaultRefSlot for StaticVault {
    fn manifest(&self) -> &ModuleManifest {
        &self.0
    }
    fn health(&self) -> SlotHealth {
        SlotHealth::Healthy
    }
    fn resolve_secret(&self, secret_ref: &SecretRef) -> Result<String> {
        let _ = secret_ref;
        Ok("test-static-secret".to_string())
    }
    fn resolve_named(&self, _name: &str) -> Result<Option<String>> {
        Ok(None)
    }
    fn redact_text(&self, input: &str) -> String {
        input.to_string()
    }
    fn redact_json(&self, _value: &mut serde_json::Value) {}
}

fn test_manifest(slot: SlotKind) -> ModuleManifest {
    ModuleManifest {
        id: "test-oauth".to_string(),
        version: "0.1.0".to_string(),
        slot,
        sha256: String::new(),
        ed25519_sig: String::new(),
        capabilities: Vec::new(),
        description: "test".to_string(),
        builtin: true,
    }
}

fn test_identity(dir: &std::path::Path) -> DefaultIdentity {
    let oauth = OAuth21Config {
        enabled: true,
        public_base_url: "https://oauth.cardo.example".to_string(),
        passphrase_ref: serde_json::from_str(r#""env:TEST_PASS""#).unwrap(),
        jwt_secret_ref: serde_json::from_str(r#""env:TEST_JWT""#).unwrap(),
        csrf_secret_ref: serde_json::from_str(r#""env:TEST_CSRF""#).unwrap(),
        static_client_id: Some("static-client".to_string()),
        static_client_secret_ref: Some(serde_json::from_str(r#""env:TEST_CLIENT_SEC""#).unwrap()),
        allowed_scopes: vec!["mcp:tools".to_string(), "mcp:nmem".to_string()],
        access_token_ttl_secs: 3600,
        refresh_token_ttl_days: 30,
        state_file: dir.join("oauth-state.json"),
    };
    DefaultIdentity::new(
        test_manifest(SlotKind::Identity),
        IdentityConfig {
            oauth21: Some(oauth),
            ..IdentityConfig::default()
        },
        Vec::new(),
        PathBuf::from(dir),
        Arc::new(StaticVault(test_manifest(SlotKind::VaultRef))),
    )
}

fn valid_authorize_params() -> AuthorizeParams {
    AuthorizeParams {
        response_type: "code".to_string(),
        client_id: "static-client".to_string(),
        redirect_uri: "https://client.example.com/cb".to_string(),
        code_challenge: "a".repeat(43),
        code_challenge_method: "S256".to_string(),
        state: "state-123".to_string(),
        scope: "mcp:tools".to_string(),
        resource: String::new(),
    }
}

fn encode_form(pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

fn parse_location_query(resp: &cardo_core::module::OAuthHttpResponse) -> BTreeMap<String, String> {
    let loc = resp
        .headers
        .get("location")
        .expect("missing location header");
    let parsed = Url::parse(loc).expect("invalid location url");
    parsed.query_pairs().into_owned().collect()
}

#[test]
fn dcr_and_authorize_enforce_allowed_scopes() {
    let dir = tempfile::tempdir().unwrap();
    let id = test_identity(dir.path());

    let wildcard_body = serde_json::json!({
        "redirect_uris": ["https://client.example.com/cb"],
        "scope": "*"
    })
    .to_string();
    let resp = id
        .handle_dcr_register("POST", wildcard_body.as_bytes())
        .unwrap();
    assert_eq!(resp.status, 400);
    assert!(resp.body.contains("invalid_client_metadata"));

    let unlisted_body = serde_json::json!({
        "redirect_uris": ["https://client.example.com/cb"],
        "scope": "mcp:tools admin:all"
    })
    .to_string();
    let resp = id
        .handle_dcr_register("POST", unlisted_body.as_bytes())
        .unwrap();
    assert_eq!(resp.status, 400);
    assert!(resp.body.contains("invalid_client_metadata"));

    let ok_body = serde_json::json!({
        "redirect_uris": ["https://client.example.com/cb"],
        "scope": "mcp:tools mcp:nmem"
    })
    .to_string();
    let resp = id.handle_dcr_register("POST", ok_body.as_bytes()).unwrap();
    assert_eq!(resp.status, 201);

    let challenge = "a".repeat(43);
    let mut bad_params = AuthorizeParams {
        response_type: "code".to_string(),
        client_id: "static-client".to_string(),
        redirect_uri: "https://client.example.com/cb".to_string(),
        code_challenge: challenge.clone(),
        code_challenge_method: "S256".to_string(),
        state: "st1".to_string(),
        scope: "*".to_string(),
        resource: String::new(),
    };
    match id.validate_authorize_params(&mut bad_params) {
        AuthorizeValidation::RedirectError { error, .. } => {
            assert_eq!(error, "invalid_scope");
        }
        _ => panic!("wildcard scope must be rejected with invalid_scope"),
    }

    let mut ok_params = AuthorizeParams {
        response_type: "code".to_string(),
        client_id: "static-client".to_string(),
        redirect_uri: "https://client.example.com/cb".to_string(),
        code_challenge: challenge,
        code_challenge_method: "S256".to_string(),
        state: "st2".to_string(),
        scope: "mcp:tools mcp:nmem".to_string(),
        resource: String::new(),
    };
    assert!(matches!(
        id.validate_authorize_params(&mut ok_params),
        AuthorizeValidation::Valid(_)
    ));
}

#[test]
fn redirect_uri_rejects_credentials_and_control_chars() {
    let cred_pair = ["https://", "u", ":", "p", "@client.example.com/cb"].concat();
    let cred_user = ["https://", "u", "@client.example.com/cb"].concat();
    assert!(!is_allowed_redirect_uri(&cred_pair));
    assert!(!is_allowed_redirect_uri(&cred_user));
    assert!(!is_allowed_redirect_uri(
        "https://client.example.com/cb\r\nX-Inject: 1"
    ));
    assert!(is_allowed_redirect_uri("https://client.example.com/cb"));
    assert!(is_allowed_redirect_uri("http://127.0.0.1:8080/cb"));
}

#[test]
fn extract_token_client_auth_accepts_case_insensitive_basic_scheme() {
    let dir = tempfile::tempdir().unwrap();
    let id = test_identity(dir.path());
    let expected_secret = "test-static-secret";
    let encoded = BASE64_STD.encode(format!("static-client:{expected_secret}"));

    for scheme in ["BASIC", "Basic", "basic", "bAsIc"] {
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), format!("{scheme} {encoded}"));
        let client = id
            .extract_token_client_auth(&headers, &BTreeMap::new())
            .unwrap();
        assert_eq!(client.client_id, "static-client");
    }
}

#[test]
fn csrf_token_roundtrip_tampering_binding_and_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let id = test_identity(dir.path());
    let params = valid_authorize_params();

    let token = id.create_csrf_token(&params).unwrap();
    assert!(id.verify_csrf_token(&token, &params));

    assert!(!id.verify_csrf_token("no-dot-token", &params));
    assert!(!id.verify_csrf_token(".sig", &params));
    assert!(!id.verify_csrf_token("payload.", &params));
    assert!(!id.verify_csrf_token(&format!("{token}.extra"), &params));

    let (enc, sig) = token.split_once('.').unwrap();
    let tampered_sig = format!("{enc}.{}", "A".repeat(sig.len()));
    assert!(!id.verify_csrf_token(&tampered_sig, &params));

    let mut wrong_binding = valid_authorize_params();
    wrong_binding.state = "other-state".to_string();
    assert!(!id.verify_csrf_token(&token, &wrong_binding));

    let expired_payload = serde_json::json!({
        "n": "nonce",
        "exp": Utc::now().timestamp_millis() - 5_000,
        "h": params.binding_hash(),
    });
    let expired_enc = base64url_encode(&serde_json::to_vec(&expired_payload).unwrap());
    let expired_sig = hmac_sha256_b64url(b"test-static-secret", expired_enc.as_bytes());
    let expired_token = format!("{expired_enc}.{expired_sig}");
    assert!(!id.verify_csrf_token(&expired_token, &params));
}

#[test]
fn normalize_oauth_resource_canonicalizes_and_rejects_invalid_targets() {
    let dir = tempfile::tempdir().unwrap();
    let id = test_identity(dir.path());

    assert_eq!(id.normalize_oauth_resource("   "), Ok(String::new()));
    assert_eq!(
        id.normalize_oauth_resource("https://oauth.cardo.example/"),
        Ok("https://oauth.cardo.example".to_string())
    );
    assert!(
        id.normalize_oauth_resource("https://oauth.cardo.example?foo=bar")
            .is_err()
    );
    assert!(
        id.normalize_oauth_resource("https://oauth.cardo.example#frag")
            .is_err()
    );
    assert!(id.normalize_oauth_resource("not-a-valid-url").is_err());
    assert!(
        id.normalize_oauth_resource("https://unlisted.example.com")
            .is_err()
    );
}

#[test]
fn handle_authorize_get_and_method_not_allowed_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let id = test_identity(dir.path());
    let headers = BTreeMap::new();

    let method_err = id.handle_authorize("DELETE", None, &headers, b"").unwrap();
    assert_eq!(method_err.status, 405);
    assert_eq!(
        method_err.headers.get("allow").map(String::as_str),
        Some("GET, POST")
    );

    let fatal_q = encode_form(&[
        ("response_type", "code"),
        ("client_id", "unknown-client"),
        ("redirect_uri", "https://client.example.com/cb"),
    ]);
    let fatal_resp = id
        .handle_authorize("GET", Some(&fatal_q), &headers, b"")
        .unwrap();
    assert_eq!(fatal_resp.status, 400);

    let redir_q = encode_form(&[
        ("response_type", "token"),
        ("client_id", "static-client"),
        ("redirect_uri", "https://client.example.com/cb"),
        ("state", "st-err"),
    ]);
    let redir_resp = id
        .handle_authorize("GET", Some(&redir_q), &headers, b"")
        .unwrap();
    assert_eq!(redir_resp.status, 302);
    let q = parse_location_query(&redir_resp);
    assert_eq!(
        q.get("error").map(String::as_str),
        Some("unsupported_response_type")
    );
    assert_eq!(q.get("state").map(String::as_str), Some("st-err"));

    let ok_q = encode_form(&[
        ("response_type", "code"),
        ("client_id", "static-client"),
        ("redirect_uri", "https://client.example.com/cb"),
        ("code_challenge", &"a".repeat(43)),
        ("code_challenge_method", "S256"),
        ("state", "st-ok"),
        ("scope", "mcp:tools"),
    ]);
    let ok_resp = id
        .handle_authorize("GET", Some(&ok_q), &headers, b"")
        .unwrap();
    assert_eq!(ok_resp.status, 200);
    assert!(ok_resp.body.contains("csrf_token"));
}

#[test]
fn handle_authorize_post_enforces_body_size_csrf_deny_passphrase_and_code_storage() {
    let dir = tempfile::tempdir().unwrap();
    let id = test_identity(dir.path());
    let mut form_headers = BTreeMap::new();
    form_headers.insert(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    );

    let oversized = vec![b'x'; MAX_OAUTH_BODY_BYTES + 1];
    let resp_413 = id
        .handle_authorize("POST", None, &form_headers, &oversized)
        .unwrap();
    assert_eq!(resp_413.status, 413);

    let mut json_headers = BTreeMap::new();
    json_headers.insert("content-type".to_string(), "application/json".to_string());
    let resp_400 = id
        .handle_authorize("POST", None, &json_headers, b"{not-json")
        .unwrap();
    assert_eq!(resp_400.status, 400);

    let params = valid_authorize_params();
    let valid_csrf = id.create_csrf_token(&params).unwrap();
    let base_pairs = [
        ("response_type", "code"),
        ("client_id", "static-client"),
        ("redirect_uri", "https://client.example.com/cb"),
        ("code_challenge", params.code_challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", "state-123"),
        ("scope", "mcp:tools"),
    ];

    let mut origin_headers = form_headers.clone();
    origin_headers.insert("Origin".to_string(), "null".to_string());
    let missing_csrf_body = encode_form(&base_pairs);
    let resp_no_csrf = id
        .handle_authorize("POST", None, &origin_headers, missing_csrf_body.as_bytes())
        .unwrap();
    assert_eq!(resp_no_csrf.status, 403);

    let mut bad_csrf_pairs = base_pairs.to_vec();
    bad_csrf_pairs.push(("csrf_token", "invalid.token"));
    let resp_bad_csrf = id
        .handle_authorize(
            "POST",
            None,
            &form_headers,
            encode_form(&bad_csrf_pairs).as_bytes(),
        )
        .unwrap();
    assert_eq!(resp_bad_csrf.status, 403);

    let mut deny_pairs = base_pairs.to_vec();
    deny_pairs.push(("csrf_token", &valid_csrf));
    deny_pairs.push(("decision", "deny"));
    let resp_deny = id
        .handle_authorize(
            "POST",
            None,
            &form_headers,
            encode_form(&deny_pairs).as_bytes(),
        )
        .unwrap();
    assert_eq!(resp_deny.status, 302);
    let deny_q = parse_location_query(&resp_deny);
    assert_eq!(
        deny_q.get("error").map(String::as_str),
        Some("access_denied")
    );

    let mut wrong_pass_pairs = base_pairs.to_vec();
    wrong_pass_pairs.push(("csrf_token", &valid_csrf));
    wrong_pass_pairs.push(("passphrase", "wrong-passphrase"));
    let resp_wrong_pass = id
        .handle_authorize(
            "POST",
            None,
            &form_headers,
            encode_form(&wrong_pass_pairs).as_bytes(),
        )
        .unwrap();
    assert_eq!(resp_wrong_pass.status, 403);

    let mut ok_pairs = base_pairs.to_vec();
    ok_pairs.push(("csrf_token", &valid_csrf));
    ok_pairs.push(("passphrase", "test-static-secret"));
    let resp_ok = id
        .handle_authorize(
            "POST",
            None,
            &form_headers,
            encode_form(&ok_pairs).as_bytes(),
        )
        .unwrap();
    assert_eq!(resp_ok.status, 302);
    let ok_q = parse_location_query(&resp_ok);
    let code = ok_q.get("code").expect("missing code");
    assert_eq!(ok_q.get("state").map(String::as_str), Some("state-123"));
    assert_eq!(
        ok_q.get("iss").map(String::as_str),
        Some("https://oauth.cardo.example")
    );
    let codes = id.auth_codes.read().unwrap();
    assert!(!codes.contains_key(code));
    assert!(codes.contains_key(&sha256_hex(code.as_bytes())));
}

#[test]
fn extract_token_client_auth_rejects_conflicts_malformed_basic_and_dcr_mismatches() {
    let dir = tempfile::tempdir().unwrap();
    let id = test_identity(dir.path());
    let secret = "test-static-secret";
    let basic_valid = format!(
        "Basic {}",
        BASE64_STD.encode(format!("static-client:{secret}"))
    );

    let mut conflict_hdrs = BTreeMap::new();
    conflict_hdrs.insert("Authorization".to_string(), basic_valid.clone());
    let mut conflict_params = BTreeMap::new();
    conflict_params.insert("client_id".to_string(), "other-client".to_string());
    assert!(
        id.extract_token_client_auth(&conflict_hdrs, &conflict_params)
            .is_err()
    );

    let mut dual_secret_params = BTreeMap::new();
    dual_secret_params.insert("client_id".to_string(), "static-client".to_string());
    dual_secret_params.insert("client_secret".to_string(), secret.to_string());
    assert!(
        id.extract_token_client_auth(&conflict_hdrs, &dual_secret_params)
            .is_err()
    );

    for bad_basic in [
        "Basic !!!not-base64!!!".to_string(),
        format!("Basic {}", BASE64_STD.encode("no-colon")),
        format!("Basic {}", BASE64_STD.encode(":empty-id")),
        format!("Basic {}", BASE64_STD.encode("static-client:wrong-secret")),
    ] {
        let mut h = BTreeMap::new();
        h.insert("Authorization".to_string(), bad_basic);
        assert!(id.extract_token_client_auth(&h, &BTreeMap::new()).is_err());
    }

    let public_dcr_body = serde_json::json!({
        "redirect_uris": ["https://client.example.com/cb"],
        "token_endpoint_auth_method": "none",
        "scope": "mcp:tools"
    })
    .to_string();
    let public_resp = id
        .handle_dcr_register("POST", public_dcr_body.as_bytes())
        .unwrap();
    assert_eq!(public_resp.status, 201);
    let public_json: serde_json::Value = serde_json::from_str(&public_resp.body).unwrap();
    let public_id = public_json["client_id"].as_str().unwrap().to_string();

    let mut pub_ok = BTreeMap::new();
    pub_ok.insert("client_id".to_string(), public_id.clone());
    assert!(
        id.extract_token_client_auth(&BTreeMap::new(), &pub_ok)
            .is_ok()
    );

    let mut pub_with_secret = pub_ok;
    pub_with_secret.insert("client_secret".to_string(), "unexpected".to_string());
    assert!(
        id.extract_token_client_auth(&BTreeMap::new(), &pub_with_secret)
            .is_err()
    );
}
