//! OAuth 2.1 `/oauth/token` endpoint: `authorization_code` (PKCE S256) and
//! single-use `refresh_token` rotation with reuse detection.

use super::is_valid_pkce_verifier;
use crate::identity::oauth_http::{
    cors_no_content, header_value_ci, json_response, parse_request_params,
};
use crate::identity::oauth_store::{AccessTokenRecord, RefreshTokenRecord};
use crate::identity::{DefaultIdentity, MAX_OAUTH_BODY_BYTES};
use anyhow::Result;
use cardo_core::crypto::{constant_time_str_eq, pkce_s256_challenge, random_base64url, sha256_hex};
use cardo_core::module::OAuthHttpResponse;
use chrono::Utc;
use std::collections::BTreeMap;

impl DefaultIdentity {
    pub(in crate::identity) fn handle_token(
        &self,
        method: &str,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Result<OAuthHttpResponse> {
        if method.eq_ignore_ascii_case("OPTIONS") {
            return Ok(cors_no_content());
        }
        if !method.eq_ignore_ascii_case("POST") {
            return Ok(json_response(
                405,
                &serde_json::json!({ "error": "invalid_request" }),
                &[("allow", "POST, OPTIONS")],
            ));
        }
        if !self.oauth_ready() {
            return Ok(json_response(
                503,
                &serde_json::json!({ "error": "temporarily_unavailable" }),
                &[],
            ));
        }
        if body.len() > MAX_OAUTH_BODY_BYTES {
            return Ok(json_response(
                413,
                &serde_json::json!({ "error": "invalid_request" }),
                &[],
            ));
        }

        let Some(oauth) = self.oauth_cfg() else {
            return Ok(json_response(
                503,
                &serde_json::json!({ "error": "temporarily_unavailable" }),
                &[],
            ));
        };
        let Some(base_url) = self.oauth_base_url.as_deref() else {
            return Ok(json_response(
                503,
                &serde_json::json!({ "error": "temporarily_unavailable" }),
                &[],
            ));
        };

        let content_type = header_value_ci(headers, "content-type").unwrap_or("");
        let Ok(params) = parse_request_params(content_type, body) else {
            return Ok(json_response(
                400,
                &serde_json::json!({ "error": "invalid_request" }),
                &[],
            ));
        };

        let Ok(client) = self.extract_token_client_auth(headers, &params) else {
            return Ok(json_response(
                401,
                &serde_json::json!({ "error": "invalid_client" }),
                &[("www-authenticate", "Basic realm=\"oauth\"")],
            ));
        };

        let grant_type = params.get("grant_type").map(|s| s.trim()).unwrap_or("");
        let now_ms = Utc::now().timestamp_millis();
        let access_ttl_secs = oauth.access_token_ttl_secs.max(60);
        let refresh_ttl_ms = (oauth.refresh_token_ttl_days.max(1) as i64) * 86_400 * 1000;

        if grant_type == "authorization_code" {
            let code = params.get("code").map(|s| s.trim()).unwrap_or("");
            let redirect_uri = params.get("redirect_uri").map(|s| s.trim()).unwrap_or("");
            let code_verifier = params.get("code_verifier").map(|s| s.trim()).unwrap_or("");
            let raw_resource = params.get("resource").map(|s| s.trim()).unwrap_or("");

            if code.is_empty() || redirect_uri.is_empty() || code_verifier.is_empty() {
                return Ok(json_response(
                    400,
                    &serde_json::json!({
                        "error": "invalid_request",
                        "error_description": "Missing code, redirect_uri, or code_verifier"
                    }),
                    &[],
                ));
            }
            if !is_valid_pkce_verifier(code_verifier) {
                return Ok(json_response(
                    400,
                    &serde_json::json!({
                        "error": "invalid_grant",
                        "error_description": "Invalid PKCE code_verifier format"
                    }),
                    &[],
                ));
            }

            // Single-use: consume authorization code immediately.
            let code_hash = sha256_hex(code.as_bytes());
            let record = {
                let mut codes = self
                    .auth_codes
                    .write()
                    .map_err(|_| anyhow::anyhow!("auth_codes lock poisoned"))?;
                codes.retain(|_, rec| rec.expires_at_ms > now_ms);
                codes.remove(&code_hash)
            };

            let Some(rec) = record else {
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_grant" }),
                    &[],
                ));
            };
            if rec.expires_at_ms <= now_ms
                || rec.client_id != client.client_id
                || rec.redirect_uri != redirect_uri
            {
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_grant" }),
                    &[],
                ));
            }

            let computed = pkce_s256_challenge(code_verifier);
            if !constant_time_str_eq(&computed, &rec.code_challenge) {
                return Ok(json_response(
                    400,
                    &serde_json::json!({
                        "error": "invalid_grant",
                        "error_description": "PKCE S256 verification failed"
                    }),
                    &[],
                ));
            }

            let Ok(norm_res) = self.normalize_oauth_resource(raw_resource) else {
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_target" }),
                    &[],
                ));
            };
            if !rec.resource.is_empty() && !norm_res.is_empty() && rec.resource != norm_res {
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_target" }),
                    &[],
                ));
            }

            let audience = if !norm_res.is_empty() {
                norm_res
            } else if !rec.resource.is_empty() {
                rec.resource
            } else {
                base_url.to_string()
            };

            let family_id = format!("fam_{}", random_base64url(12));
            let access_token = format!("at_{}", random_base64url(32));
            let refresh_token = format!("rt_{}", random_base64url(32));
            let access_hash = sha256_hex(access_token.as_bytes());
            let refresh_hash = sha256_hex(refresh_token.as_bytes());

            {
                let mut store = self
                    .oauth_store
                    .write()
                    .map_err(|_| anyhow::anyhow!("oauth state lock poisoned"))?;
                store.reload_if_changed();
                store.state.access_tokens.insert(
                    access_hash,
                    AccessTokenRecord {
                        client_id: client.client_id.clone(),
                        subject: "owner".to_string(),
                        scope: rec.scope.clone(),
                        resource: audience.clone(),
                        family_id: family_id.clone(),
                        issued_at_ms: now_ms,
                        expires_at_ms: now_ms + (access_ttl_secs as i64) * 1000,
                    },
                );
                store.state.refresh_tokens.insert(
                    refresh_hash,
                    RefreshTokenRecord {
                        client_id: client.client_id,
                        subject: "owner".to_string(),
                        scope: rec.scope.clone(),
                        resource: audience.clone(),
                        family_id,
                        issued_at_ms: now_ms,
                        expires_at_ms: now_ms + refresh_ttl_ms,
                    },
                );
                store.save(now_ms)?;
            }

            return Ok(json_response(
                200,
                &serde_json::json!({
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": access_ttl_secs,
                    "refresh_token": refresh_token,
                    "scope": rec.scope,
                    "resource": audience,
                }),
                &[],
            ));
        }

        if grant_type == "refresh_token" {
            let refresh_token = params.get("refresh_token").map(|s| s.trim()).unwrap_or("");
            let raw_resource = params.get("resource").map(|s| s.trim()).unwrap_or("");
            if refresh_token.is_empty() {
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_request", "error_description": "Missing refresh_token" }),
                    &[],
                ));
            }
            let Ok(norm_res) = self.normalize_oauth_resource(raw_resource) else {
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_target" }),
                    &[],
                ));
            };

            let old_hash = sha256_hex(refresh_token.as_bytes());
            let mut store = self
                .oauth_store
                .write()
                .map_err(|_| anyhow::anyhow!("oauth state lock poisoned"))?;
            store.reload_if_changed();

            // OAuth 2.1 strict single-use refresh rotation: detect replay & revoke family!
            if let Some(compromised_family) =
                store.state.rotated_refresh_hashes.get(&old_hash).cloned()
            {
                store
                    .state
                    .refresh_tokens
                    .retain(|_, r| r.family_id != compromised_family);
                store
                    .state
                    .access_tokens
                    .retain(|_, a| a.family_id != compromised_family);
                let _ = store.save(now_ms);
                return Ok(json_response(
                    400,
                    &serde_json::json!({
                        "error": "invalid_grant",
                        "error_description": "Refresh token reuse detected; token family revoked"
                    }),
                    &[],
                ));
            }

            let Some(rec) = store.state.refresh_tokens.remove(&old_hash) else {
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_grant" }),
                    &[],
                ));
            };
            if rec.expires_at_ms <= now_ms {
                let _ = store.save(now_ms);
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_grant" }),
                    &[],
                ));
            }
            if rec.client_id != client.client_id {
                // Restore untouched so a cross-client probe cannot DoS the legitimate owner's token.
                store.state.refresh_tokens.insert(old_hash, rec);
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_grant" }),
                    &[],
                ));
            }

            // Enforce RFC 8707 resource boundary on refresh.
            let mut audience = rec.resource.clone();
            if !norm_res.is_empty() {
                if !rec.resource.is_empty() && rec.resource != base_url && norm_res != rec.resource
                {
                    // Put back untouched since resource check failed before rotation.
                    store.state.refresh_tokens.insert(old_hash, rec);
                    return Ok(json_response(
                        400,
                        &serde_json::json!({ "error": "invalid_target" }),
                        &[],
                    ));
                }
                audience = norm_res;
            }

            // Rotate refresh token and issue fresh opaque access + refresh pair.
            store
                .state
                .rotated_refresh_hashes
                .insert(old_hash, rec.family_id.clone());

            let new_access = format!("at_{}", random_base64url(32));
            let new_refresh = format!("rt_{}", random_base64url(32));
            let new_access_hash = sha256_hex(new_access.as_bytes());
            let new_refresh_hash = sha256_hex(new_refresh.as_bytes());

            store.state.access_tokens.insert(
                new_access_hash,
                AccessTokenRecord {
                    client_id: client.client_id.clone(),
                    subject: rec.subject.clone(),
                    scope: rec.scope.clone(),
                    resource: audience.clone(),
                    family_id: rec.family_id.clone(),
                    issued_at_ms: now_ms,
                    expires_at_ms: now_ms + (access_ttl_secs as i64) * 1000,
                },
            );
            store.state.refresh_tokens.insert(
                new_refresh_hash,
                RefreshTokenRecord {
                    client_id: client.client_id,
                    subject: rec.subject,
                    scope: rec.scope.clone(),
                    resource: rec.resource,
                    family_id: rec.family_id,
                    issued_at_ms: now_ms,
                    expires_at_ms: now_ms + refresh_ttl_ms,
                },
            );
            store.save(now_ms)?;

            return Ok(json_response(
                200,
                &serde_json::json!({
                    "access_token": new_access,
                    "token_type": "Bearer",
                    "expires_in": access_ttl_secs,
                    "refresh_token": new_refresh,
                    "scope": rec.scope,
                    "resource": audience,
                }),
                &[],
            ));
        }

        Ok(json_response(
            400,
            &serde_json::json!({ "error": "unsupported_grant_type" }),
            &[],
        ))
    }
}
