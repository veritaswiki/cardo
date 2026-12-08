use super::is_valid_pkce_verifier;
use crate::identity::oauth_http::{
    cors_no_content, header_value_ci, json_response, parse_request_params,
};
use crate::identity::oauth_store::{AccessTokenRecord, RefreshTokenRecord};
use crate::identity::{DefaultIdentity, MAX_OAUTH_BODY_BYTES};
use anyhow::Result;
use cardo_core::ZeroizingString;
use cardo_core::crypto::{constant_time_str_eq, pkce_s256_challenge, random_base64url, sha256_hex};
use cardo_core::module::OAuthHttpResponse;
use chrono::Utc;
use std::collections::BTreeMap;

const MIN_ACCESS_TOKEN_TTL_SECS: u64 = 60;
const MAX_ACCESS_TOKEN_TTL_SECS: u64 = 365 * 86_400;
const MIN_REFRESH_TOKEN_TTL_DAYS: u64 = 1;
const MAX_REFRESH_TOKEN_TTL_DAYS: u64 = 3650;
const MILLIS_PER_SEC: i64 = 1_000;
const MILLIS_PER_DAY: i64 = 86_400 * 1_000;

pub(super) fn compute_token_expirations_ms(
    now_ms: i64,
    access_token_ttl_secs: u64,
    refresh_token_ttl_days: u64,
) -> (u64, i64, i64) {
    let access_ttl_secs =
        access_token_ttl_secs.clamp(MIN_ACCESS_TOKEN_TTL_SECS, MAX_ACCESS_TOKEN_TTL_SECS);
    let refresh_ttl_days =
        refresh_token_ttl_days.clamp(MIN_REFRESH_TOKEN_TTL_DAYS, MAX_REFRESH_TOKEN_TTL_DAYS);
    let access_ttl_ms = i64::try_from(access_ttl_secs)
        .unwrap_or(i64::MAX)
        .saturating_mul(MILLIS_PER_SEC);
    let refresh_ttl_ms = i64::try_from(refresh_ttl_days)
        .unwrap_or(i64::MAX)
        .saturating_mul(MILLIS_PER_DAY);
    let access_expires_at_ms = now_ms.saturating_add(access_ttl_ms);
    let refresh_expires_at_ms = now_ms.saturating_add(refresh_ttl_ms);
    (access_ttl_secs, access_expires_at_ms, refresh_expires_at_ms)
}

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
        let (access_ttl_secs, access_expires_at_ms, refresh_expires_at_ms) =
            compute_token_expirations_ms(
                now_ms,
                oauth.access_token_ttl_secs,
                oauth.refresh_token_ttl_days,
            );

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
            let access_token = ZeroizingString::new(format!("at_{}", random_base64url(32)));
            let refresh_token = ZeroizingString::new(format!("rt_{}", random_base64url(32)));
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
                        expires_at_ms: access_expires_at_ms,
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
                        expires_at_ms: refresh_expires_at_ms,
                    },
                );
                store.save(now_ms)?;
            }

            return Ok(json_response(
                200,
                &serde_json::json!({
                    "access_token": access_token.as_str(),
                    "token_type": "Bearer",
                    "expires_in": access_ttl_secs,
                    "refresh_token": refresh_token.as_str(),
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
                if let Err(err) = store.save(now_ms) {
                    let sanitized = self.vault.redact_text(&err.to_string());
                    tracing::warn!(
                        error = %sanitized,
                        "failed persisting oauth state after refresh token replay revocation"
                    );
                }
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
                store.state.refresh_tokens.insert(old_hash, rec);
                return Ok(json_response(
                    400,
                    &serde_json::json!({ "error": "invalid_grant" }),
                    &[],
                ));
            }

            let mut audience = rec.resource.clone();
            if !norm_res.is_empty() {
                if !rec.resource.is_empty() && rec.resource != base_url && norm_res != rec.resource
                {
                    store.state.refresh_tokens.insert(old_hash, rec);
                    return Ok(json_response(
                        400,
                        &serde_json::json!({ "error": "invalid_target" }),
                        &[],
                    ));
                }
                audience = norm_res;
            }

            store
                .state
                .rotated_refresh_hashes
                .insert(old_hash, rec.family_id.clone());

            let new_access = ZeroizingString::new(format!("at_{}", random_base64url(32)));
            let new_refresh = ZeroizingString::new(format!("rt_{}", random_base64url(32)));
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
                    expires_at_ms: access_expires_at_ms,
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
                    expires_at_ms: refresh_expires_at_ms,
                },
            );
            store.save(now_ms)?;

            return Ok(json_response(
                200,
                &serde_json::json!({
                    "access_token": new_access.as_str(),
                    "token_type": "Bearer",
                    "expires_in": access_ttl_secs,
                    "refresh_token": new_refresh.as_str(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_token_expirations_saturates_extreme_ttls_without_overflow() {
        let now_ms = 1_760_000_000_000i64;
        let (access_ttl_secs, access_exp, refresh_exp) =
            compute_token_expirations_ms(now_ms, u64::MAX, u64::MAX);
        assert_eq!(access_ttl_secs, MAX_ACCESS_TOKEN_TTL_SECS);
        assert!(access_exp > now_ms);
        assert!(refresh_exp > now_ms);
        assert!(refresh_exp >= access_exp);

        let (_, sat_access_exp, sat_refresh_exp) =
            compute_token_expirations_ms(i64::MAX - 10, u64::MAX, u64::MAX);
        assert_eq!(sat_access_exp, i64::MAX);
        assert_eq!(sat_refresh_exp, i64::MAX);

        let (min_access_ttl, min_access_exp, min_refresh_exp) =
            compute_token_expirations_ms(now_ms, 0, 0);
        assert_eq!(min_access_ttl, MIN_ACCESS_TOKEN_TTL_SECS);
        assert_eq!(min_access_exp, now_ms + 60_000);
        assert_eq!(min_refresh_exp, now_ms + 86_400_000);
    }
}
