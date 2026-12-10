use super::{
    NormalizedOAuthProfile, find_oauth_provider, json_string_or_int, map_tenant_store_error,
    redirect_302, sanitize_relative_redirect, user_agent_header,
};
use crate::http_util::{
    OAUTH_STATE_COOKIE_NAME, PulseParams, api_err, append_set_cookie,
    build_oauth_state_cookie_header, build_session_cookie_header, emit_gateway_pulse,
    extract_cookie_value, resolve_public_base_url, scrub_text,
};
use crate::state::{KernelState, resolve_secret_value};
use crate::store::OAuthUpsertParams;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use cardo_core::CARDO_VERSION;
use cardo_core::config::{ExternalOAuthKind, OutboundLane, classify_outbound_lane};
use cardo_core::crypto::{
    constant_time_str_eq, generate_prefixed_token, hash_token_sha256_hex, pkce_s256_challenge,
    random_base64url,
};
use cardo_core::model::{ErrorClass, Severity, StreamKind};
use cardo_core::update::build_http_client;
use cardo_core::zeroize_secret::ZeroizingString;
use chrono::{Duration as ChronoDuration, Utc};
use std::collections::HashMap;
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::Duration;

const MAX_OAUTH_UPSTREAM_BODY_BYTES: usize = 256 * 1024;

enum OAuthBodyReadError {
    TooLarge,
    Transport,
}

async fn read_oauth_response_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, OAuthBodyReadError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(OAuthBodyReadError::TooLarge);
    }
    let initial_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map_or(0, |n| n.min(max_bytes));
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| OAuthBodyReadError::Transport)?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(OAuthBodyReadError::TooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn read_oauth_body_or_fail<'a>(
    resp: reqwest::Response,
    too_large_code: &'a str,
    transport_code: &'a str,
    label: &str,
) -> std::result::Result<Vec<u8>, (&'a str, String)> {
    match read_oauth_response_bounded(resp, MAX_OAUTH_UPSTREAM_BODY_BYTES).await {
        Ok(bytes) => Ok(bytes),
        Err(OAuthBodyReadError::TooLarge) => Err((
            too_large_code,
            format!("{label} response exceeded size limit"),
        )),
        Err(OAuthBodyReadError::Transport) => Err((
            transport_code,
            format!("failed reading {label} response body"),
        )),
    }
}

fn zeroizing_from_bytes(bytes: Vec<u8>) -> ZeroizingString {
    match String::from_utf8(bytes) {
        Ok(s) => ZeroizingString::new(s),
        Err(err) => {
            let mut raw = err.into_bytes();
            let lossy = ZeroizingString::new(String::from_utf8_lossy(&raw).into_owned());
            raw.fill(0);
            black_box(&raw);
            compiler_fence(Ordering::SeqCst);
            lossy
        }
    }
}

fn extract_oauth_access_token(token_bytes: Vec<u8>) -> Option<ZeroizingString> {
    let token_text = zeroizing_from_bytes(token_bytes);
    let candidate = serde_json::from_str::<serde_json::Value>(token_text.as_str())
        .ok()
        .and_then(|v| {
            v.get("access_token")
                .and_then(serde_json::Value::as_str)
                .map(ZeroizingString::new)
        })
        .or_else(|| {
            let synthetic =
                ZeroizingString::new(format!("http://cardo.example/?{}", token_text.as_str()));
            reqwest::Url::parse(synthetic.as_str()).ok().and_then(|u| {
                u.query_pairs()
                    .find(|(k, _)| k == "access_token")
                    .map(|(_, v)| ZeroizingString::new(v.into_owned()))
            })
        });
    candidate.filter(|s| !s.trim().is_empty())
}

fn extract_oidc_profile(userinfo_json: &serde_json::Value) -> Option<NormalizedOAuthProfile> {
    let sub = json_string_or_int(userinfo_json.get("sub"))?;
    let email = json_string_or_int(userinfo_json.get("email"));
    let email_verified = userinfo_json
        .get("email_verified")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let login = json_string_or_int(userinfo_json.get("preferred_username"))
        .or_else(|| json_string_or_int(userinfo_json.get("nickname")));
    let display_name = json_string_or_int(userinfo_json.get("name"));
    let avatar_url = json_string_or_int(userinfo_json.get("picture"));
    Some(NormalizedOAuthProfile {
        sub,
        email,
        email_verified,
        login,
        display_name,
        avatar_url,
    })
}

fn extract_github_profile(
    userinfo_json: &serde_json::Value,
    emails_items: Option<&[serde_json::Value]>,
) -> Option<NormalizedOAuthProfile> {
    let sub = json_string_or_int(userinfo_json.get("id"))?;
    let login = json_string_or_int(userinfo_json.get("login"));
    let display_name = json_string_or_int(userinfo_json.get("name")).or_else(|| login.clone());
    let avatar_url = json_string_or_int(userinfo_json.get("avatar_url"));
    let mut email = json_string_or_int(userinfo_json.get("email"));
    let mut email_verified = false;

    if let Some(items) = emails_items {
        let is_true =
            |v: Option<&serde_json::Value>| v.and_then(serde_json::Value::as_bool) == Some(true);
        let pick = email
            .as_deref()
            .and_then(|pub_em| {
                items.iter().find(|it| {
                    is_true(it.get("verified"))
                        && json_string_or_int(it.get("email"))
                            .is_some_and(|e| e.eq_ignore_ascii_case(pub_em))
                })
            })
            .or_else(|| {
                items
                    .iter()
                    .find(|it| is_true(it.get("primary")) && is_true(it.get("verified")))
            })
            .or_else(|| items.iter().find(|it| is_true(it.get("verified"))));
        if let Some(em) = pick.and_then(|f| json_string_or_int(f.get("email"))) {
            email = Some(em);
            email_verified = true;
        }
    }

    Some(NormalizedOAuthProfile {
        sub,
        email,
        email_verified,
        login,
        display_name,
        avatar_url,
    })
}

pub(in crate::api) async fn api_auth_oauth_start_handler(
    State(state): State<Arc<KernelState>>,
    Path(provider_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    if !rt.config.identity.accounts.enabled {
        return api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "accounts_disabled",
            ErrorClass::AuthDenied,
            "account authentication is disabled",
        );
    }
    let Some(provider) = find_oauth_provider(&rt, &provider_id).cloned() else {
        return api_err(
            &rt,
            StatusCode::NOT_FOUND,
            "oauth_provider_not_found",
            ErrorClass::None,
            "unknown OAuth provider",
        );
    };
    let Some(authorize_base) = provider.resolved_authorize_url() else {
        return api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "oauth_provider_misconfigured",
            ErrorClass::ConfigInvalid,
            "OAuth provider missing authorize_url",
        );
    };

    let oauth_state = random_base64url(24);
    let pkce_verifier = random_base64url(32);
    let code_challenge = pkce_s256_challenge(&pkce_verifier);
    let redirect_to = sanitize_relative_redirect(query.get("next").map(String::as_str));
    let expires_at = Utc::now() + ChronoDuration::minutes(10);

    let st_db = oauth_state.clone();
    let prov_db = provider.id.clone();
    let ver_db = pkce_verifier.clone();
    let redir_db = redirect_to.clone();
    if let Err(err) = state
        .with_store(move |s| {
            s.insert_oauth_login_state(&st_db, &prov_db, &ver_db, &redir_db, expires_at)
        })
        .await
    {
        return api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "oauth_state_persist_failed",
            ErrorClass::Internal,
            err.to_string(),
        );
    }

    let public_base = resolve_public_base_url(&rt, &headers);
    let callback_url = format!("{public_base}/api/auth/oauth/{}/callback", provider.id);
    let scopes = provider.resolved_scopes().join(" ");

    let Ok(mut authorize_url) = reqwest::Url::parse(authorize_base) else {
        return api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "oauth_provider_misconfigured",
            ErrorClass::ConfigInvalid,
            "invalid authorize_url on OAuth provider",
        );
    };
    {
        let mut qp = authorize_url.query_pairs_mut();
        qp.append_pair("response_type", "code")
            .append_pair("client_id", &provider.client_id)
            .append_pair("redirect_uri", &callback_url)
            .append_pair("scope", &scopes)
            .append_pair("state", &oauth_state)
            .append_pair("code_challenge", &code_challenge)
            .append_pair("code_challenge_method", "S256");
    }

    let mut resp = redirect_302(authorize_url.as_str());
    let state_cookie = build_oauth_state_cookie_header(&rt, &headers, &oauth_state, 600);
    append_set_cookie(&mut resp, &state_cookie);
    resp
}

pub(in crate::api) async fn api_auth_oauth_callback_handler(
    State(state): State<Arc<KernelState>>,
    Path(provider_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let rt = state.runtime.load();
    let clear_state_cookie = build_oauth_state_cookie_header(&rt, &headers, "", 0);
    let fail = |status, code, class, msg: &str| {
        let mut resp = api_err(&rt, status, code, class, msg);
        append_set_cookie(&mut resp, &clear_state_cookie);
        resp
    };
    let bad_req =
        |code, msg: &str| fail(StatusCode::BAD_REQUEST, code, ErrorClass::AuthDenied, msg);
    let internal_err = |code, msg: &str| {
        fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            code,
            ErrorClass::Internal,
            msg,
        )
    };
    let non_empty_query = |k: &str| query.get(k).map(|s| s.trim()).filter(|s| !s.is_empty());

    if !rt.config.identity.accounts.enabled {
        return fail(
            StatusCode::FORBIDDEN,
            "accounts_disabled",
            ErrorClass::AuthDenied,
            "account authentication is disabled",
        );
    }

    let Some(provider) = find_oauth_provider(&rt, &provider_id).cloned() else {
        return fail(
            StatusCode::NOT_FOUND,
            "oauth_provider_not_found",
            ErrorClass::None,
            "unknown OAuth provider",
        );
    };

    if let Some(idp_err) = non_empty_query("error") {
        let clean = scrub_text(&rt, idp_err);
        let mut dest = reqwest::Url::parse("http://cardo.example/").ok();
        let location = if let Some(ref mut u) = dest {
            u.query_pairs_mut().append_pair("auth_error", &clean);
            format!("/?{}", u.query().unwrap_or("auth_error=oauth_denied"))
        } else {
            "/?auth_error=oauth_denied".to_string()
        };
        let mut resp = redirect_302(&location);
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    }

    let Some(query_state) = non_empty_query("state") else {
        return bad_req("invalid_oauth_state", "missing OAuth state parameter");
    };

    let Some(cookie_state) = extract_cookie_value(&headers, OAUTH_STATE_COOKIE_NAME) else {
        return bad_req("invalid_oauth_state", "missing OAuth state cookie");
    };

    if !constant_time_str_eq(query_state, &cookie_state) {
        return bad_req("invalid_oauth_state", "OAuth state cookie mismatch");
    }

    let st_db = query_state.to_string();
    let prov_db = provider.id.clone();
    let consumed_state = match state
        .with_store(move |s| s.consume_oauth_login_state(&st_db, &prov_db))
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            return bad_req(
                "invalid_oauth_state",
                "OAuth state is invalid, expired, or already used",
            );
        }
        Err(err) => return internal_err("oauth_state_lookup_failed", &err.to_string()),
    };

    let Some(code) = non_empty_query("code") else {
        return bad_req("missing_oauth_code", "missing OAuth authorization code");
    };

    let (Some(token_url), Some(userinfo_url)) = (
        provider.resolved_token_url(),
        provider.resolved_userinfo_url(),
    ) else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "oauth_provider_misconfigured",
            ErrorClass::ConfigInvalid,
            "OAuth provider missing token_url or userinfo_url",
        );
    };

    let client_secret = match resolve_secret_value(&rt, &provider.client_secret_ref) {
        Ok(s) => ZeroizingString::new(s),
        Err(_) => {
            return fail(
                StatusCode::SERVICE_UNAVAILABLE,
                "oauth_secret_unavailable",
                ErrorClass::AuthDenied,
                "OAuth client secret unavailable from vault_ref",
            );
        }
    };

    let effective_proxy = provider
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if classify_outbound_lane(token_url, &rt.config.outbound) == OutboundLane::External {
                rt.config
                    .outbound
                    .external_proxy_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            } else {
                None
            }
        });

    let http_client = match build_http_client(
        &format!("cardo/{CARDO_VERSION}"),
        effective_proxy,
        Duration::from_secs(15),
        true,
        true,
    ) {
        Ok(c) => c,
        Err(err) => return internal_err("oauth_http_client_failed", &err.to_string()),
    };

    let public_base = resolve_public_base_url(&rt, &headers);
    let callback_url = format!("{public_base}/api/auth/oauth/{}/callback", provider.id);

    let bad_gw = |code, msg: &str| {
        fail(
            StatusCode::BAD_GATEWAY,
            code,
            ErrorClass::UpstreamError,
            msg,
        )
    };
    let form_params = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", callback_url.as_str()),
        ("client_id", provider.client_id.as_str()),
        ("client_secret", client_secret.as_str()),
        ("code_verifier", consumed_state.pkce_verifier.as_str()),
    ];
    let token_resp = match http_client
        .post(token_url)
        .header(header::ACCEPT, "application/json")
        .form(&form_params)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return bad_gw(
                "oauth_token_exchange_failed",
                &format!("OAuth token endpoint unreachable: {}", err.without_url()),
            );
        }
    };

    let token_status = token_resp.status();
    if !token_status.is_success() {
        return bad_gw(
            "oauth_token_exchange_failed",
            &format!(
                "OAuth token exchange failed with HTTP {}",
                token_status.as_u16()
            ),
        );
    }
    let token_bytes = match read_oauth_body_or_fail(
        token_resp,
        "oauth_token_response_too_large",
        "oauth_token_exchange_failed",
        "OAuth token",
    )
    .await
    {
        Ok(b) => b,
        Err((c, m)) => return bad_gw(c, &m),
    };

    let Some(access_token) = extract_oauth_access_token(token_bytes) else {
        return bad_gw(
            "oauth_missing_access_token",
            "OAuth token response did not contain an access_token",
        );
    };

    let bearer_header = ZeroizingString::new(format!("Bearer {}", access_token.as_str()));
    let userinfo_resp = match http_client
        .get(userinfo_url)
        .header(header::ACCEPT, "application/json")
        .header(header::AUTHORIZATION, bearer_header.as_str())
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return bad_gw(
                "oauth_userinfo_failed",
                &format!("OAuth userinfo endpoint unreachable: {}", err.without_url()),
            );
        }
    };
    if !userinfo_resp.status().is_success() {
        return bad_gw(
            "oauth_userinfo_failed",
            &format!(
                "OAuth userinfo failed with HTTP {}",
                userinfo_resp.status().as_u16()
            ),
        );
    }

    let userinfo_bytes = match read_oauth_body_or_fail(
        userinfo_resp,
        "oauth_userinfo_too_large",
        "oauth_userinfo_failed",
        "OAuth userinfo",
    )
    .await
    {
        Ok(b) => b,
        Err((c, m)) => return bad_gw(c, &m),
    };

    let Ok(userinfo_json) = serde_json::from_slice::<serde_json::Value>(&userinfo_bytes) else {
        return bad_gw(
            "oauth_userinfo_invalid",
            "OAuth userinfo returned invalid JSON",
        );
    };

    let profile = match provider.kind {
        ExternalOAuthKind::Google | ExternalOAuthKind::Oidc => {
            let Some(profile) = extract_oidc_profile(&userinfo_json) else {
                return bad_gw(
                    "oauth_missing_sub",
                    "OIDC/Google userinfo missing 'sub' claim",
                );
            };
            profile
        }
        ExternalOAuthKind::Github => {
            if json_string_or_int(userinfo_json.get("id")).is_none() {
                return bad_gw("oauth_missing_sub", "GitHub userinfo missing 'id' field");
            }
            let emails_url = format!("{}/emails", userinfo_url.trim_end_matches('/'));
            let emails_items = if let Ok(emails_resp) = http_client
                .get(&emails_url)
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, bearer_header.as_str())
                .send()
                .await
                && emails_resp.status().is_success()
                && let Ok(bytes) =
                    read_oauth_response_bounded(emails_resp, MAX_OAUTH_UPSTREAM_BODY_BYTES).await
                && let Ok(serde_json::Value::Array(items)) =
                    serde_json::from_slice::<serde_json::Value>(&bytes)
            {
                Some(items)
            } else {
                None
            };
            let Some(profile) = extract_github_profile(&userinfo_json, emails_items.as_deref())
            else {
                return bad_gw("oauth_missing_sub", "GitHub userinfo missing 'id' field");
            };
            profile
        }
    };

    let session_token = generate_prefixed_token("cardo_sid");
    let session_token_hash = hash_token_sha256_hex(&session_token);
    let ttl_hours = rt.config.identity.accounts.session_ttl_hours.max(1);
    let reg_mode = rt.config.identity.accounts.registration_mode;
    let ua = user_agent_header(&headers);
    let prov_id_db = provider.id.clone();
    let hash_db = session_token_hash.clone();
    let ua_db = ua.clone();

    let upsert_res = state
        .with_store(move |s| {
            Ok(s.upsert_oauth_user_and_session(OAuthUpsertParams {
                provider: &prov_id_db,
                provider_sub: &profile.sub,
                email: profile.email.as_deref(),
                email_verified: profile.email_verified,
                login: profile.login.as_deref(),
                display_name: profile.display_name.as_deref(),
                avatar_url: profile.avatar_url.as_deref(),
                registration_mode: reg_mode,
                session_token_hash: &hash_db,
                user_agent: ua_db.as_deref(),
                session_ttl_hours: ttl_hours,
            }))
        })
        .await;

    let (user, _sid) = match upsert_res {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(err)) => {
            let mut resp = map_tenant_store_error(&rt, err);
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
        Err(err) => return internal_err("oauth_upsert_failed", &err.to_string()),
    };

    let summary = format!(
        "user '{}' authenticated via OAuth provider '{}'",
        user.username, provider.id
    );
    emit_gateway_pulse(
        &state,
        PulseParams {
            req_id: None,
            source: "auth".to_string(),
            endpoint_id: Some(format!("oauth:{}", provider.id)),
            kind: StreamKind::AuditEvent,
            severity: Severity::Ok,
            status: Some(StatusCode::FOUND.as_u16()),
            err_class: ErrorClass::None,
            ttft_ms: None,
            total_ms: None,
            bytes: None,
            summary: &summary,
        },
    );

    let dest = sanitize_relative_redirect(Some(&consumed_state.redirect_to));
    let mut resp = redirect_302(&dest);
    let session_cookie = build_session_cookie_header(
        &rt,
        &headers,
        &session_token,
        ttl_hours.saturating_mul(3600),
    );
    append_set_cookie(&mut resp, &session_cookie);
    append_set_cookie(&mut resp, &clear_state_cookie);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn oauth_token_extraction_zeroizes_and_redacts_debug() {
        let tok = extract_oauth_access_token(br#"{"access_token":"tok-json-secret"}"#.to_vec())
            .expect("json token");
        assert_eq!(tok.as_str(), "tok-json-secret");
        assert_eq!(format!("{tok:?}"), "[REDACTED]");

        let form_tok =
            extract_oauth_access_token(b"access_token=tok-form-secret&token_type=bearer".to_vec())
                .expect("form token");
        assert_eq!(form_tok.as_str(), "tok-form-secret");
        assert_eq!(format!("{form_tok:?}"), "[REDACTED]");

        let invalid_utf8 = zeroizing_from_bytes(vec![0xff, b'a', b'b']);
        assert_eq!(format!("{invalid_utf8:?}"), "[REDACTED]");

        assert!(extract_oauth_access_token(br#"{"access_token":"   "}"#.to_vec()).is_none());
        assert!(extract_oauth_access_token(b"token_type=bearer".to_vec()).is_none());
    }

    #[test]
    fn oidc_profile_email_verified_is_fail_closed() {
        let missing = json!({
            "sub": "oidc-1",
            "email": "admin@example.com",
            "preferred_username": "admin"
        });
        let p_missing = extract_oidc_profile(&missing).expect("profile");
        assert!(!p_missing.email_verified);
        assert_eq!(p_missing.email.as_deref(), Some("admin@example.com"));

        let str_true = json!({
            "sub": "oidc-2",
            "email": "admin@example.com",
            "email_verified": "true"
        });
        assert!(
            !extract_oidc_profile(&str_true)
                .expect("profile")
                .email_verified
        );

        let bool_false = json!({
            "sub": "oidc-3",
            "email": "admin@example.com",
            "email_verified": false
        });
        assert!(
            !extract_oidc_profile(&bool_false)
                .expect("profile")
                .email_verified
        );

        let num_one = json!({
            "sub": "oidc-4",
            "email": "admin@example.com",
            "email_verified": 1
        });
        assert!(
            !extract_oidc_profile(&num_one)
                .expect("profile")
                .email_verified
        );

        let bool_true = json!({
            "sub": "oidc-5",
            "email": "admin@example.com",
            "email_verified": true
        });
        assert!(
            extract_oidc_profile(&bool_true)
                .expect("profile")
                .email_verified
        );

        let missing_sub = json!({ "email": "admin@example.com", "email_verified": true });
        assert!(extract_oidc_profile(&missing_sub).is_none());
    }

    #[test]
    fn github_profile_requires_verified_emails_record() {
        let user = json!({
            "id": 42,
            "login": "octocat",
            "email": "admin@example.com"
        });

        let no_emails = extract_github_profile(&user, None).expect("profile");
        assert_eq!(no_emails.email.as_deref(), Some("admin@example.com"));
        assert!(!no_emails.email_verified);

        let unverified = vec![json!({
            "email": "admin@example.com",
            "primary": true,
            "verified": false
        })];
        let p_unverified = extract_github_profile(&user, Some(&unverified)).expect("profile");
        assert_eq!(p_unverified.email.as_deref(), Some("admin@example.com"));
        assert!(!p_unverified.email_verified);

        let verified_public = vec![
            json!({
                "email": "primary@example.com",
                "primary": true,
                "verified": true
            }),
            json!({
                "email": "ADMIN@example.com",
                "primary": false,
                "verified": true
            }),
        ];
        let p_verified_pub =
            extract_github_profile(&user, Some(&verified_public)).expect("profile");
        assert_eq!(p_verified_pub.email.as_deref(), Some("ADMIN@example.com"));
        assert!(p_verified_pub.email_verified);

        let fallback_primary = vec![
            json!({
                "email": "admin@example.com",
                "primary": false,
                "verified": false
            }),
            json!({
                "email": "verified-primary@example.com",
                "primary": true,
                "verified": true
            }),
        ];
        let p_fallback = extract_github_profile(&user, Some(&fallback_primary)).expect("profile");
        assert_eq!(
            p_fallback.email.as_deref(),
            Some("verified-primary@example.com")
        );
        assert!(p_fallback.email_verified);

        let hidden_email_user = json!({
            "id": 43,
            "login": "hidden"
        });
        let verified_secondary = vec![json!({
            "email": "sec@example.com",
            "primary": false,
            "verified": true
        })];
        let p_hidden =
            extract_github_profile(&hidden_email_user, Some(&verified_secondary)).expect("profile");
        assert_eq!(p_hidden.email.as_deref(), Some("sec@example.com"));
        assert!(p_hidden.email_verified);
    }
}
