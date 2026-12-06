//! External OAuth / OIDC SSO start and callback handlers with PKCE S256 and dual state checks.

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
use chrono::{Duration as ChronoDuration, Utc};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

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

    if !rt.config.identity.accounts.enabled {
        let mut resp = api_err(
            &rt,
            StatusCode::FORBIDDEN,
            "accounts_disabled",
            ErrorClass::AuthDenied,
            "account authentication is disabled",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    }

    let Some(provider) = find_oauth_provider(&rt, &provider_id).cloned() else {
        let mut resp = api_err(
            &rt,
            StatusCode::NOT_FOUND,
            "oauth_provider_not_found",
            ErrorClass::None,
            "unknown OAuth provider",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    };

    if let Some(idp_err) = query
        .get("error")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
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

    let Some(query_state) = query
        .get("state")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        let mut resp = api_err(
            &rt,
            StatusCode::BAD_REQUEST,
            "invalid_oauth_state",
            ErrorClass::AuthDenied,
            "missing OAuth state parameter",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    };

    let Some(cookie_state) = extract_cookie_value(&headers, OAUTH_STATE_COOKIE_NAME) else {
        let mut resp = api_err(
            &rt,
            StatusCode::BAD_REQUEST,
            "invalid_oauth_state",
            ErrorClass::AuthDenied,
            "missing OAuth state cookie",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    };

    if !constant_time_str_eq(query_state, &cookie_state) {
        let mut resp = api_err(
            &rt,
            StatusCode::BAD_REQUEST,
            "invalid_oauth_state",
            ErrorClass::AuthDenied,
            "OAuth state cookie mismatch",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    }

    let st_db = query_state.to_string();
    let prov_db = provider.id.clone();
    let consumed_state = match state
        .with_store(move |s| s.consume_oauth_login_state(&st_db, &prov_db))
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            let mut resp = api_err(
                &rt,
                StatusCode::BAD_REQUEST,
                "invalid_oauth_state",
                ErrorClass::AuthDenied,
                "OAuth state is invalid, expired, or already used",
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
        Err(err) => {
            let mut resp = api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "oauth_state_lookup_failed",
                ErrorClass::Internal,
                err.to_string(),
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
    };

    let Some(code) = query
        .get("code")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        let mut resp = api_err(
            &rt,
            StatusCode::BAD_REQUEST,
            "missing_oauth_code",
            ErrorClass::AuthDenied,
            "missing OAuth authorization code",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    };

    let (Some(token_url), Some(userinfo_url)) = (
        provider.resolved_token_url(),
        provider.resolved_userinfo_url(),
    ) else {
        let mut resp = api_err(
            &rt,
            StatusCode::INTERNAL_SERVER_ERROR,
            "oauth_provider_misconfigured",
            ErrorClass::ConfigInvalid,
            "OAuth provider missing token_url or userinfo_url",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    };

    let client_secret = match resolve_secret_value(&rt, &provider.client_secret_ref) {
        Ok(s) => s,
        Err(_) => {
            let mut resp = api_err(
                &rt,
                StatusCode::SERVICE_UNAVAILABLE,
                "oauth_secret_unavailable",
                ErrorClass::AuthDenied,
                "OAuth client secret unavailable from vault_ref",
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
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
        Err(err) => {
            let mut resp = api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "oauth_http_client_failed",
                ErrorClass::Internal,
                err.to_string(),
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
    };

    let public_base = resolve_public_base_url(&rt, &headers);
    let callback_url = format!("{public_base}/api/auth/oauth/{}/callback", provider.id);

    // 1. Exchange authorization code for access_token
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
            let mut resp = api_err(
                &rt,
                StatusCode::BAD_GATEWAY,
                "oauth_token_exchange_failed",
                ErrorClass::UpstreamError,
                format!("OAuth token endpoint unreachable: {}", err.without_url()),
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
    };

    let token_status = token_resp.status();
    let token_text = token_resp.text().await.unwrap_or_default();
    if !token_status.is_success() {
        let mut resp = api_err(
            &rt,
            StatusCode::BAD_GATEWAY,
            "oauth_token_exchange_failed",
            ErrorClass::UpstreamError,
            format!(
                "OAuth token exchange failed with HTTP {}",
                token_status.as_u16()
            ),
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    }

    let access_token = serde_json::from_str::<serde_json::Value>(&token_text)
        .ok()
        .and_then(|v| {
            v.get("access_token")
                .and_then(serde_json::Value::as_str)
                .map(String::from)
        })
        .or_else(|| {
            // Fallback for x-www-form-urlencoded token responses
            reqwest::Url::parse(&format!("http://cardo.example/?{token_text}"))
                .ok()
                .and_then(|u| {
                    u.query_pairs()
                        .find(|(k, _)| k == "access_token")
                        .map(|(_, v)| v.into_owned())
                })
        });

    let Some(access_token) = access_token.filter(|s| !s.trim().is_empty()) else {
        let mut resp = api_err(
            &rt,
            StatusCode::BAD_GATEWAY,
            "oauth_missing_access_token",
            ErrorClass::UpstreamError,
            "OAuth token response did not contain an access_token",
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    };

    // 2. Fetch userinfo profile (+ GitHub `/user/emails` fallback)
    let userinfo_resp = match http_client
        .get(userinfo_url)
        .header(header::ACCEPT, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            let mut resp = api_err(
                &rt,
                StatusCode::BAD_GATEWAY,
                "oauth_userinfo_failed",
                ErrorClass::UpstreamError,
                format!("OAuth userinfo endpoint unreachable: {}", err.without_url()),
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
    };
    if !userinfo_resp.status().is_success() {
        let mut resp = api_err(
            &rt,
            StatusCode::BAD_GATEWAY,
            "oauth_userinfo_failed",
            ErrorClass::UpstreamError,
            format!(
                "OAuth userinfo failed with HTTP {}",
                userinfo_resp.status().as_u16()
            ),
        );
        append_set_cookie(&mut resp, &clear_state_cookie);
        return resp;
    }

    let userinfo_json: serde_json::Value = match userinfo_resp.json().await {
        Ok(v) => v,
        Err(_) => {
            let mut resp = api_err(
                &rt,
                StatusCode::BAD_GATEWAY,
                "oauth_userinfo_invalid",
                ErrorClass::UpstreamError,
                "OAuth userinfo returned invalid JSON",
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
    };

    let profile = match provider.kind {
        ExternalOAuthKind::Google | ExternalOAuthKind::Oidc => {
            let Some(sub) = json_string_or_int(userinfo_json.get("sub")) else {
                let mut resp = api_err(
                    &rt,
                    StatusCode::BAD_GATEWAY,
                    "oauth_missing_sub",
                    ErrorClass::UpstreamError,
                    "OIDC/Google userinfo missing 'sub' claim",
                );
                append_set_cookie(&mut resp, &clear_state_cookie);
                return resp;
            };
            let email = json_string_or_int(userinfo_json.get("email"));
            let email_verified = userinfo_json
                .get("email_verified")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            let login = json_string_or_int(userinfo_json.get("preferred_username"))
                .or_else(|| json_string_or_int(userinfo_json.get("nickname")));
            let display_name = json_string_or_int(userinfo_json.get("name"));
            let avatar_url = json_string_or_int(userinfo_json.get("picture"));
            NormalizedOAuthProfile {
                sub,
                email,
                email_verified,
                login,
                display_name,
                avatar_url,
            }
        }
        ExternalOAuthKind::Github => {
            let Some(sub) = json_string_or_int(userinfo_json.get("id")) else {
                let mut resp = api_err(
                    &rt,
                    StatusCode::BAD_GATEWAY,
                    "oauth_missing_sub",
                    ErrorClass::UpstreamError,
                    "GitHub userinfo missing 'id' field",
                );
                append_set_cookie(&mut resp, &clear_state_cookie);
                return resp;
            };
            let login = json_string_or_int(userinfo_json.get("login"));
            let display_name =
                json_string_or_int(userinfo_json.get("name")).or_else(|| login.clone());
            let avatar_url = json_string_or_int(userinfo_json.get("avatar_url"));
            let mut email = json_string_or_int(userinfo_json.get("email"));
            let mut email_verified = email.is_some();

            // GitHub `/user/emails` fallback when public profile email is hidden.
            if email.is_none() {
                let emails_url = format!("{}/emails", userinfo_url.trim_end_matches('/'));
                if let Ok(emails_resp) = http_client
                    .get(&emails_url)
                    .header(header::ACCEPT, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                    .send()
                    .await
                    && emails_resp.status().is_success()
                    && let Ok(serde_json::Value::Array(items)) =
                        emails_resp.json::<serde_json::Value>().await
                {
                    let pick = items
                        .iter()
                        .find(|item| {
                            item.get("primary").and_then(serde_json::Value::as_bool) == Some(true)
                                && item.get("verified").and_then(serde_json::Value::as_bool)
                                    == Some(true)
                        })
                        .or_else(|| {
                            items.iter().find(|item| {
                                item.get("verified").and_then(serde_json::Value::as_bool)
                                    == Some(true)
                            })
                        });
                    if let Some(found) = pick
                        && let Some(em) = json_string_or_int(found.get("email"))
                    {
                        email = Some(em);
                        email_verified = true;
                    }
                }
            }

            NormalizedOAuthProfile {
                sub,
                email,
                email_verified,
                login,
                display_name,
                avatar_url,
            }
        }
    };

    // 3. Link or provision user + Personal Workspace + Session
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

    let (user, _ws_id, _sid) = match upsert_res {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(err)) => {
            let mut resp = map_tenant_store_error(&rt, err);
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
        Err(err) => {
            let mut resp = api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "oauth_upsert_failed",
                ErrorClass::Internal,
                err.to_string(),
            );
            append_set_cookie(&mut resp, &clear_state_cookie);
            return resp;
        }
    };

    let _ = state.refresh_tenant_routes().await;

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
