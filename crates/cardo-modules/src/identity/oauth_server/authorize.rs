use super::{
    AuthorizeParams, AuthorizeValidation, is_valid_pkce_challenge, validate_client_redirect,
    validate_requested_scopes,
};
use crate::identity::oauth_http::{
    build_redirect_uri, header_value_ci, html_response, parse_request_params, parse_urlencoded,
    percent_decode_plus, redirect_response, render_consent_page, render_error_page,
};
use crate::identity::oauth_store::{AuthCodeRecord, ClientKind, ResolvedClient};
use crate::identity::{
    AUTH_CODE_TTL_MS, CSRF_TTL_MS, DefaultIdentity, MAX_OAUTH_BODY_BYTES, MAX_PENDING_CODES,
};
use anyhow::Result;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use cardo_core::crypto::{
    base64url_decode, base64url_encode, constant_time_str_eq, hmac_sha256_b64url, random_base64url,
    sha256_hex,
};
use cardo_core::module::OAuthHttpResponse;
use chrono::Utc;
use std::collections::BTreeMap;
use url::Url;

impl DefaultIdentity {
    pub(in crate::identity) fn resolve_oauth_client(
        &self,
        client_id: &str,
    ) -> Option<ResolvedClient> {
        let id = client_id.trim();
        if id.is_empty() {
            return None;
        }
        if let Some(oauth) = self.oauth_cfg()
            && let Some(ref static_id) = oauth.static_client_id
            && constant_time_str_eq(id, static_id)
        {
            let has_secret = oauth.static_client_secret_ref.is_some();
            return Some(ResolvedClient {
                kind: ClientKind::Static,
                client_id: static_id.clone(),
                client_name: "Pre-provisioned Client".to_string(),
                redirect_uris: Vec::new(),
                token_endpoint_auth_method: if has_secret {
                    "client_secret_basic".to_string()
                } else {
                    "none".to_string()
                },
                client_secret_hash: None,
            });
        }

        let mut store = self.oauth_store.write().ok()?;
        store.reload_if_changed();
        let dcr = store.state.clients.get(id)?.clone();
        Some(ResolvedClient {
            kind: ClientKind::Dcr,
            client_id: dcr.client_id,
            client_name: dcr.client_name,
            redirect_uris: dcr.redirect_uris,
            token_endpoint_auth_method: dcr.token_endpoint_auth_method,
            client_secret_hash: dcr.client_secret_hash,
        })
    }

    pub(in crate::identity) fn normalize_oauth_resource(
        &self,
        raw: &str,
    ) -> std::result::Result<String, ()> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(String::new());
        }
        let parsed = Url::parse(trimmed).map_err(|_| ())?;
        if parsed.fragment().is_some() || parsed.query().is_some() {
            return Err(());
        }
        let origin = parsed.origin().ascii_serialization();
        let clean_path = parsed.path().trim_end_matches('/');
        let canonical = if clean_path.is_empty() || clean_path == "/" {
            origin
        } else {
            format!("{origin}{clean_path}")
        };
        if !self.valid_resources.contains(&canonical) {
            return Err(());
        }
        Ok(canonical)
    }

    pub(in crate::identity) fn create_csrf_token(
        &self,
        binding: &AuthorizeParams,
    ) -> Result<String> {
        let oauth = self
            .oauth_cfg()
            .ok_or_else(|| anyhow::anyhow!("oauth21 not configured"))?;
        let secret = self.vault.resolve_secret(&oauth.csrf_secret_ref)?;
        let payload = serde_json::json!({
            "n": random_base64url(16),
            "exp": Utc::now().timestamp_millis() + CSRF_TTL_MS,
            "h": binding.binding_hash(),
        });
        let encoded = base64url_encode(&serde_json::to_vec(&payload)?);
        let sig = hmac_sha256_b64url(secret.as_bytes(), encoded.as_bytes());
        Ok(format!("{encoded}.{sig}"))
    }

    pub(in crate::identity) fn verify_csrf_token(
        &self,
        token: &str,
        binding: &AuthorizeParams,
    ) -> bool {
        let Some(oauth) = self.oauth_cfg() else {
            return false;
        };
        let Ok(secret) = self.vault.resolve_secret(&oauth.csrf_secret_ref) else {
            return false;
        };
        let Some((encoded, sig)) = token.trim().split_once('.') else {
            return false;
        };
        if encoded.is_empty() || sig.is_empty() || sig.contains('.') {
            return false;
        }
        let expected_sig = hmac_sha256_b64url(secret.as_bytes(), encoded.as_bytes());
        if !constant_time_str_eq(sig, &expected_sig) {
            return false;
        }
        let Ok(raw_bytes) = base64url_decode(encoded) else {
            return false;
        };
        let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&raw_bytes) else {
            return false;
        };
        let exp = payload
            .get("exp")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        if exp <= Utc::now().timestamp_millis() {
            return false;
        }
        let hash = payload
            .get("h")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        constant_time_str_eq(hash, &binding.binding_hash())
    }

    pub(in crate::identity) fn handle_authorize(
        &self,
        method: &str,
        query: Option<&str>,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Result<OAuthHttpResponse> {
        if !self.oauth_ready() {
            return Ok(html_response(
                503,
                render_error_page("OAuth Unavailable", "OAuth 2.1 server is not configured."),
            ));
        }
        let Some(base_url) = self.oauth_base_url.as_deref() else {
            return Ok(html_response(
                503,
                render_error_page("OAuth Unavailable", "OAuth 2.1 base URL is missing."),
            ));
        };

        if method.eq_ignore_ascii_case("GET") {
            let map = parse_urlencoded(query.unwrap_or(""));
            let mut params = AuthorizeParams::from_map(&map);
            let client = match self.validate_authorize_params(&mut params) {
                AuthorizeValidation::Valid(c) => c,
                AuthorizeValidation::Fatal(msg) => {
                    return Ok(html_response(
                        400,
                        render_error_page("Invalid Authorization Request", &msg),
                    ));
                }
                AuthorizeValidation::RedirectError { error, description } => {
                    let loc = build_redirect_uri(
                        &params.redirect_uri,
                        &[
                            ("error", &error),
                            ("error_description", &description),
                            ("state", &params.state),
                            ("iss", base_url),
                        ],
                    )?;
                    return Ok(redirect_response(&loc));
                }
            };
            let csrf = self.create_csrf_token(&params)?;
            let html = render_consent_page(base_url, &params, &client, &csrf, None);
            return Ok(html_response(200, html));
        }

        if method.eq_ignore_ascii_case("POST") {
            if body.len() > MAX_OAUTH_BODY_BYTES {
                return Ok(html_response(
                    413,
                    render_error_page("Payload Too Large", "Request body exceeds limit."),
                ));
            }
            let content_type = header_value_ci(headers, "content-type").unwrap_or("");
            let form = match parse_request_params(content_type, body) {
                Ok(p) => p,
                Err(_) => {
                    return Ok(html_response(
                        400,
                        render_error_page(
                            "Invalid Authorization Request",
                            "Malformed request body.",
                        ),
                    ));
                }
            };
            let mut params = AuthorizeParams::from_map(&form);
            let client = match self.validate_authorize_params(&mut params) {
                AuthorizeValidation::Valid(c) => c,
                AuthorizeValidation::Fatal(msg) => {
                    return Ok(html_response(
                        400,
                        render_error_page("Invalid Authorization Request", &msg),
                    ));
                }
                AuthorizeValidation::RedirectError { error, description } => {
                    let loc = build_redirect_uri(
                        &params.redirect_uri,
                        &[
                            ("error", &error),
                            ("error_description", &description),
                            ("state", &params.state),
                            ("iss", base_url),
                        ],
                    )?;
                    return Ok(redirect_response(&loc));
                }
            };

            let has_browser_origin = header_value_ci(headers, "origin").is_some()
                || header_value_ci(headers, "referer").is_some();
            if let Some(csrf_token) = form.get("csrf_token") {
                if !self.verify_csrf_token(csrf_token, &params) {
                    let fresh_csrf = self.create_csrf_token(&params)?;
                    let html = render_consent_page(
                        base_url,
                        &params,
                        &client,
                        &fresh_csrf,
                        Some("Session expired or invalid CSRF token."),
                    );
                    return Ok(html_response(403, html));
                }
            } else if has_browser_origin {
                let fresh_csrf = self.create_csrf_token(&params)?;
                let html = render_consent_page(
                    base_url,
                    &params,
                    &client,
                    &fresh_csrf,
                    Some("Missing CSRF token."),
                );
                return Ok(html_response(403, html));
            }

            let decision = form.get("decision").map(|s| s.trim()).unwrap_or("approve");
            if decision.eq_ignore_ascii_case("deny") {
                let loc = build_redirect_uri(
                    &params.redirect_uri,
                    &[
                        ("error", "access_denied"),
                        ("error_description", "The resource owner denied the request"),
                        ("state", &params.state),
                        ("iss", base_url),
                    ],
                )?;
                return Ok(redirect_response(&loc));
            }

            let oauth = self
                .oauth_cfg()
                .ok_or_else(|| anyhow::anyhow!("oauth21 not configured"))?;
            let expected_passphrase = self.vault.resolve_secret(&oauth.passphrase_ref)?;
            let submitted_passphrase = form.get("passphrase").map(String::as_str).unwrap_or("");
            if !constant_time_str_eq(submitted_passphrase, &expected_passphrase) {
                let fresh_csrf = self.create_csrf_token(&params)?;
                let html = render_consent_page(
                    base_url,
                    &params,
                    &client,
                    &fresh_csrf,
                    Some("Invalid passphrase."),
                );
                return Ok(html_response(403, html));
            }

            let code = random_base64url(32);
            let code_hash = sha256_hex(code.as_bytes());
            let now_ms = Utc::now().timestamp_millis();
            {
                let mut codes = self
                    .auth_codes
                    .write()
                    .map_err(|_| anyhow::anyhow!("auth_codes lock poisoned"))?;
                codes.retain(|_, rec| rec.expires_at_ms > now_ms);
                if codes.len() >= MAX_PENDING_CODES
                    && let Some(oldest_key) = codes
                        .iter()
                        .min_by_key(|(_, rec)| rec.expires_at_ms)
                        .map(|(k, _)| k.clone())
                {
                    codes.remove(&oldest_key);
                }
                codes.insert(
                    code_hash,
                    AuthCodeRecord {
                        client_id: client.client_id,
                        redirect_uri: params.redirect_uri.clone(),
                        code_challenge: params.code_challenge.clone(),
                        scope: params.scope.clone(),
                        resource: params.resource.clone(),
                        expires_at_ms: now_ms + AUTH_CODE_TTL_MS,
                    },
                );
            }

            let loc = build_redirect_uri(
                &params.redirect_uri,
                &[("code", &code), ("state", &params.state), ("iss", base_url)],
            )?;
            return Ok(redirect_response(&loc));
        }

        let mut resp = html_response(
            405,
            render_error_page("Method Not Allowed", "Use GET or POST."),
        );
        resp.headers
            .insert("allow".to_string(), "GET, POST".to_string());
        Ok(resp)
    }

    pub(in crate::identity) fn validate_authorize_params(
        &self,
        params: &mut AuthorizeParams,
    ) -> AuthorizeValidation {
        let Some(client) = self.resolve_oauth_client(&params.client_id) else {
            return AuthorizeValidation::Fatal("Unknown client_id".to_string());
        };
        if !validate_client_redirect(&client, &params.redirect_uri) {
            return AuthorizeValidation::Fatal("Invalid or unregistered redirect_uri".to_string());
        }
        if params.response_type != "code" {
            return AuthorizeValidation::RedirectError {
                error: "unsupported_response_type".to_string(),
                description: "Only response_type=code is supported".to_string(),
            };
        }
        if params.code_challenge_method != "S256"
            || !is_valid_pkce_challenge(&params.code_challenge)
        {
            return AuthorizeValidation::RedirectError {
                error: "invalid_request".to_string(),
                description: "PKCE S256 code_challenge is required".to_string(),
            };
        }
        match self.normalize_oauth_resource(&params.resource) {
            Ok(canonical) => params.resource = canonical,
            Err(()) => {
                return AuthorizeValidation::RedirectError {
                    error: "invalid_target".to_string(),
                    description: "Unsupported RFC 8707 resource parameter".to_string(),
                };
            }
        }
        if let Some(oauth) = self.oauth_cfg()
            && !validate_requested_scopes(&params.scope, &oauth.allowed_scopes)
        {
            return AuthorizeValidation::RedirectError {
                error: "invalid_scope".to_string(),
                description: "Requested scope is not allowed".to_string(),
            };
        }
        AuthorizeValidation::Valid(client)
    }

    pub(in crate::identity) fn extract_token_client_auth(
        &self,
        headers: &BTreeMap<String, String>,
        params: &BTreeMap<String, String>,
    ) -> std::result::Result<ResolvedClient, ()> {
        let mut basic_id: Option<String> = None;
        let mut basic_secret: Option<String> = None;

        if let Some(auth_hdr) = header_value_ci(headers, "authorization") {
            let trimmed = auth_hdr.trim();
            if let Some((scheme, rest)) = trimmed.split_once(' ')
                && scheme.eq_ignore_ascii_case("basic")
            {
                let decoded_bytes = BASE64_STD.decode(rest.trim()).map_err(|_| ())?;
                let decoded = String::from_utf8(decoded_bytes).map_err(|_| ())?;
                let (id, sec) = decoded.split_once(':').ok_or(())?;
                if id.is_empty() {
                    return Err(());
                }
                basic_id = Some(percent_decode_plus(id));
                basic_secret = Some(percent_decode_plus(sec));
            }
        }

        let body_id = params
            .get("client_id")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(String::from);
        let body_secret = params.get("client_secret").cloned();

        if let (Some(b), Some(p)) = (&basic_id, &body_id)
            && b != p
        {
            return Err(());
        }
        if basic_secret.is_some() && body_secret.is_some() {
            return Err(());
        }

        let client_id = basic_id.clone().or(body_id).ok_or(())?;
        let client = self.resolve_oauth_client(&client_id).ok_or(())?;
        let presented_secret = basic_secret.or(body_secret);

        match client.kind {
            ClientKind::Static => {
                if let Some(oauth) = self.oauth_cfg()
                    && let Some(ref secret_ref) = oauth.static_client_secret_ref
                {
                    let expected = self.vault.resolve_secret(secret_ref).map_err(|_| ())?;
                    let presented = presented_secret.as_deref().ok_or(())?;
                    if !constant_time_str_eq(presented, &expected) {
                        return Err(());
                    }
                }
                Ok(client)
            }
            ClientKind::Dcr => {
                if client.token_endpoint_auth_method == "none" {
                    if presented_secret.is_some() {
                        return Err(());
                    }
                    return Ok(client);
                }
                let presented = presented_secret.as_deref().ok_or(())?;
                let expected_hash = client.client_secret_hash.as_deref().ok_or(())?;
                if !constant_time_str_eq(&sha256_hex(presented.as_bytes()), expected_hash) {
                    return Err(());
                }
                Ok(client)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::is_allowed_redirect_uri;
    use super::*;
    use cardo_core::config::{IdentityConfig, OAuth21Config, SecretRef};
    use cardo_core::module::{ModuleManifest, SlotHealth, SlotKind, VaultRefSlot};
    use std::path::PathBuf;
    use std::sync::Arc;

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
            static_client_secret_ref: Some(
                serde_json::from_str(r#""env:TEST_CLIENT_SEC""#).unwrap(),
            ),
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
}
