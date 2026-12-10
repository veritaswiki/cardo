use super::map_tenant_store_error;
use super::validation::{
    json_string_or_int, redirect_302, sanitize_relative_redirect, user_agent_header,
    validate_optional_email, validate_username,
};
use crate::state::RuntimeState;
use crate::store::TenantStoreError;
use anyhow::Result;
use axum::http::header::HeaderValue;
use axum::http::{HeaderMap, StatusCode, header};
use cardo_core::config::CardoConfig;
use serde_json::json;
use tempfile::TempDir;

#[test]
fn validate_username_enforces_length_bounds_and_normalization() {
    assert!(validate_username("a").is_err());
    assert_eq!(validate_username("ab"), Ok("ab".to_string()));

    let max_len = "a".repeat(48);
    assert_eq!(validate_username(&max_len), Ok(max_len));

    let over_max = "a".repeat(49);
    assert!(validate_username(&over_max).is_err());

    assert_eq!(
        validate_username("  Alice_01-dev.io  "),
        Ok("alice_01-dev.io".to_string())
    );
}

#[test]
fn validate_username_rejects_leading_punctuation_and_adversarial_chars() {
    for bad in [
        ".alice",
        "_alice",
        "-alice",
        "al ice",
        "alice@home",
        "alice/bob",
        "alice;drop",
        "alic\u{00e9}",
        "\u{7528}\u{6237}01",
        "alice\0bob",
    ] {
        assert!(
            validate_username(bad).is_err(),
            "expected rejection for {bad:?}"
        );
    }
}

#[test]
fn validate_optional_email_handles_boundaries_and_normalization() {
    assert_eq!(validate_optional_email(None), Ok(None));
    assert_eq!(validate_optional_email(Some("")), Ok(None));
    assert_eq!(validate_optional_email(Some("   \t  ")), Ok(None));

    let too_long = format!("{}@example.com", "a".repeat(243));
    assert_eq!(too_long.len(), 255);
    assert!(validate_optional_email(Some(&too_long)).is_err());

    for bad in [
        "a b@example.com",
        "a@exa mple.com",
        "a\nb@example.com",
        "alice.example.com",
        "@example.com",
        "alice@",
        "alice@localhost",
    ] {
        assert!(
            validate_optional_email(Some(bad)).is_err(),
            "expected rejection for {bad:?}"
        );
    }

    assert_eq!(
        validate_optional_email(Some("  Alice.Dev@Example.COM  ")),
        Ok(Some("alice.dev@example.com".to_string()))
    );
}

#[test]
fn sanitize_relative_redirect_blocks_open_redirects_backslashes_and_control_chars() {
    assert_eq!(sanitize_relative_redirect(None), "/");
    assert_eq!(sanitize_relative_redirect(Some("//evil.example/path")), "/");
    assert_eq!(
        sanitize_relative_redirect(Some("/\\evil.example/path")),
        "/"
    );
    assert_eq!(
        sanitize_relative_redirect(Some("https://evil.example/login")),
        "/"
    );
    assert_eq!(
        sanitize_relative_redirect(Some("/ok\r\nSet-Cookie: evil=1")),
        "/"
    );
    assert_eq!(sanitize_relative_redirect(Some("/ok\nX-Injected: 1")), "/");
    assert_eq!(sanitize_relative_redirect(Some("/ok\0null")), "/");
    assert_eq!(
        sanitize_relative_redirect(Some("  /console/hub?tab=sessions&page=2  ")),
        "/console/hub?tab=sessions&page=2"
    );
}

#[test]
fn redirect_302_sets_location_and_safely_omits_invalid_header() {
    let ok_resp = redirect_302("/dashboard?ok=1");
    assert_eq!(ok_resp.status(), StatusCode::FOUND);
    assert_eq!(
        ok_resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/dashboard?ok=1")
    );

    let crlf_resp = redirect_302("/bad\r\nX-Injected: 1");
    assert_eq!(crlf_resp.status(), StatusCode::FOUND);
    assert!(crlf_resp.headers().get(header::LOCATION).is_none());
}

#[test]
fn json_string_or_int_extracts_non_blank_strings_and_numbers_only() {
    assert_eq!(json_string_or_int(None), None);
    assert_eq!(
        json_string_or_int(Some(&json!("  sub-123  "))),
        Some("sub-123".to_string())
    );
    assert_eq!(json_string_or_int(Some(&json!("   "))), None);
    assert_eq!(json_string_or_int(Some(&json!(42))), Some("42".to_string()));
    assert_eq!(json_string_or_int(Some(&json!(-7))), Some("-7".to_string()));
    assert_eq!(json_string_or_int(Some(&json!(true))), None);
    assert_eq!(json_string_or_int(Some(&json!(null))), None);
    assert_eq!(json_string_or_int(Some(&json!(["a"]))), None);
    assert_eq!(json_string_or_int(Some(&json!({"k": "v"}))), None);
}

#[test]
fn user_agent_header_handles_missing_blank_and_trimmed_values() -> Result<()> {
    let empty = HeaderMap::new();
    assert_eq!(user_agent_header(&empty), None);

    let mut blank = HeaderMap::new();
    blank.insert(header::USER_AGENT, HeaderValue::from_str("   ")?);
    assert_eq!(user_agent_header(&blank), None);

    let mut valid = HeaderMap::new();
    valid.insert(
        header::USER_AGENT,
        HeaderValue::from_str("  Cardo-CLI/1.0  ")?,
    );
    assert_eq!(user_agent_header(&valid), Some("Cardo-CLI/1.0".to_string()));
    Ok(())
}

#[test]
fn map_tenant_store_error_maps_all_variants_to_exact_status_codes() -> Result<()> {
    let tmp = TempDir::new()?;
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir)?;
    let mut cfg = CardoConfig::default();
    cfg.server.data_dir = data_dir.clone();
    let modules = cardo_modules::build_default_modules(&cfg, data_dir)?;
    let rt = RuntimeState::new(cfg, modules)?;

    assert_eq!(
        map_tenant_store_error(&rt, TenantStoreError::Conflict("dup".to_string())).status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        map_tenant_store_error(&rt, TenantStoreError::Forbidden("denied".to_string())).status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        map_tenant_store_error(&rt, TenantStoreError::NotFound("missing".to_string())).status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        map_tenant_store_error(&rt, TenantStoreError::InvalidInput("bad".to_string())).status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        map_tenant_store_error(&rt, TenantStoreError::Internal(anyhow::anyhow!("boom"))).status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    Ok(())
}
