use super::*;
use crate::config::secret_ref::SecretRef;
use std::path::PathBuf;
use std::str::FromStr;

fn make_provider(kind: ExternalOAuthKind) -> ExternalOAuthProviderConfig {
    ExternalOAuthProviderConfig {
        id: format!("provider-{}", kind.as_str()),
        kind,
        display_name: None,
        client_id: "client-123".to_string(),
        client_secret_ref: SecretRef::new("env:OAUTH_CLIENT_SECRET"),
        authorize_url: None,
        token_url: None,
        userinfo_url: None,
        scopes: Vec::new(),
        proxy_url: None,
    }
}

#[test]
fn auth_scheme_requirement_roundtrip_aliases_and_strict_rejection() {
    let cases = [
        (AuthSchemeRequirement::None, "none", true),
        (AuthSchemeRequirement::StaticBearer, "static_bearer", false),
        (AuthSchemeRequirement::AdminBearer, "admin_bearer", false),
        (AuthSchemeRequirement::AdminSession, "admin_session", false),
        (AuthSchemeRequirement::AmpJwt, "amp_jwt", false),
        (AuthSchemeRequirement::OAuth21, "oauth21", false),
        (
            AuthSchemeRequirement::OAuth21OrBearer,
            "oauth21_or_bearer",
            false,
        ),
    ];

    assert_eq!(
        AuthSchemeRequirement::default(),
        AuthSchemeRequirement::None
    );

    for (variant, expected_str, expected_anon) in cases {
        assert_eq!(variant.as_str(), expected_str);
        assert_eq!(variant.to_string(), expected_str);
        assert_eq!(variant.is_anonymous(), expected_anon);
        assert_eq!(
            AuthSchemeRequirement::from_str(expected_str).unwrap(),
            variant
        );
        assert_eq!(
            AuthSchemeRequirement::from_str(&format!(" {} ", expected_str.to_ascii_uppercase()))
                .unwrap(),
            variant
        );

        let json = serde_json::to_string(&variant).unwrap();
        assert_eq!(json, format!("\"{expected_str}\""));
        assert_eq!(
            serde_json::from_str::<AuthSchemeRequirement>(&json).unwrap(),
            variant
        );
        let yaml = serde_yaml::to_string(&variant).unwrap();
        assert_eq!(
            serde_yaml::from_str::<AuthSchemeRequirement>(&yaml).unwrap(),
            variant
        );
    }

    for (alias, expected) in [
        ("anonymous", AuthSchemeRequirement::None),
        ("bearer", AuthSchemeRequirement::StaticBearer),
        ("admin", AuthSchemeRequirement::AdminSession),
        ("oauth", AuthSchemeRequirement::OAuth21),
    ] {
        assert_eq!(AuthSchemeRequirement::from_str(alias).unwrap(), expected);
        assert_eq!(
            serde_json::from_str::<AuthSchemeRequirement>(&format!("\"{alias}\"")).unwrap(),
            expected
        );
    }

    for invalid in [
        "",
        "   ",
        "unknown",
        "oauth2",
        "static-bearer",
        "admin_root",
    ] {
        assert!(AuthSchemeRequirement::from_str(invalid).is_err());
        assert!(serde_json::from_str::<AuthSchemeRequirement>(&format!("\"{invalid}\"")).is_err());
        assert!(serde_yaml::from_str::<AuthSchemeRequirement>(&format!("\"{invalid}\"")).is_err());
    }
}

#[test]
fn upstream_auth_mode_and_registration_mode_roundtrip_and_rejection() {
    assert_eq!(UpstreamAuthMode::default(), UpstreamAuthMode::None);
    for (variant, name) in [
        (UpstreamAuthMode::None, "none"),
        (UpstreamAuthMode::BearerInject, "bearer_inject"),
        (UpstreamAuthMode::HeaderInject, "header_inject"),
        (UpstreamAuthMode::Passthrough, "passthrough"),
    ] {
        assert_eq!(variant.as_str(), name);
        assert_eq!(variant.to_string(), name);
        assert_eq!(UpstreamAuthMode::from_str(name).unwrap(), variant);
        assert_eq!(
            serde_json::from_str::<UpstreamAuthMode>(&format!("\"{name}\"")).unwrap(),
            variant
        );
    }
    assert_eq!(
        UpstreamAuthMode::from_str(" STRIP ").unwrap(),
        UpstreamAuthMode::None
    );
    assert_eq!(
        serde_json::from_str::<UpstreamAuthMode>("\"strip\"").unwrap(),
        UpstreamAuthMode::None
    );
    assert!(UpstreamAuthMode::from_str("bearer").is_err());

    assert_eq!(RegistrationMode::default(), RegistrationMode::Open);
    for (variant, name) in [
        (RegistrationMode::Open, "open"),
        (RegistrationMode::InviteOnly, "invite_only"),
        (RegistrationMode::Disabled, "disabled"),
    ] {
        assert_eq!(variant.as_str(), name);
        assert_eq!(variant.to_string(), name);
        assert_eq!(RegistrationMode::from_str(name).unwrap(), variant);
        assert_eq!(
            serde_json::from_str::<RegistrationMode>(&format!("\"{name}\"")).unwrap(),
            variant
        );
    }
    assert!(RegistrationMode::from_str("closed").is_err());
}

#[test]
fn external_oauth_provider_resolution_and_debug_redaction() {
    for (kind, name, display) in [
        (ExternalOAuthKind::Google, "google", "Google"),
        (ExternalOAuthKind::Github, "github", "GitHub"),
        (ExternalOAuthKind::Oidc, "oidc", "OIDC"),
    ] {
        assert_eq!(kind.as_str(), name);
        assert_eq!(kind.to_string(), name);
        assert_eq!(kind.default_display_name(), display);
        assert_eq!(ExternalOAuthKind::from_str(name).unwrap(), kind);
    }
    assert!(ExternalOAuthKind::from_str("gitlab").is_err());

    let google = make_provider(ExternalOAuthKind::Google);
    assert_eq!(google.resolved_display_name(), "Google");
    assert_eq!(
        google.resolved_authorize_url(),
        Some(ExternalOAuthProviderConfig::GOOGLE_AUTHORIZE_URL)
    );
    assert_eq!(
        google.resolved_token_url(),
        Some(ExternalOAuthProviderConfig::GOOGLE_TOKEN_URL)
    );
    assert_eq!(
        google.resolved_userinfo_url(),
        Some(ExternalOAuthProviderConfig::GOOGLE_USERINFO_URL)
    );
    assert_eq!(google.resolved_scopes(), vec!["openid", "email", "profile"]);

    let github = make_provider(ExternalOAuthKind::Github);
    assert_eq!(github.resolved_scopes(), vec!["read:user", "user:email"]);
    assert_eq!(
        github.resolved_userinfo_url(),
        Some(ExternalOAuthProviderConfig::GITHUB_USERINFO_URL)
    );

    let mut oidc = make_provider(ExternalOAuthKind::Oidc);
    oidc.display_name = Some("   ".to_string());
    oidc.authorize_url = Some("  ".to_string());
    oidc.scopes = vec![" ".to_string(), "  custom:read ".to_string()];
    oidc.proxy_url = Some(["http://", "user", ":", "proxypass99", "@127.0.0.1:7890"].concat());
    assert_eq!(oidc.resolved_display_name(), "OIDC");
    assert_eq!(oidc.resolved_authorize_url(), None);
    assert_eq!(oidc.resolved_token_url(), None);
    assert_eq!(oidc.resolved_userinfo_url(), None);
    assert_eq!(oidc.resolved_scopes(), vec!["custom:read"]);
    let oidc_dbg = format!("{oidc:?}");
    assert!(!oidc_dbg.contains("proxypass99"));

    let amp = AmpJwtConfig {
        proxy_url: Some(["http://", "user", ":", "amppass88", "@127.0.0.1:7890"].concat()),
        ..AmpJwtConfig::default()
    };
    let amp_dbg = format!("{amp:?}");
    assert!(!amp_dbg.contains("amppass88"));
}

#[test]
fn accounts_identity_vault_and_oauth21_defaults_roundtrip() {
    let accounts = AccountsConfig::default();
    assert!(accounts.enabled);
    assert!(!accounts.require_auth);
    assert_eq!(accounts.session_ttl_hours, 168);

    let identity = IdentityConfig::default();
    assert_eq!(
        identity.probe_replay_window_secs,
        crate::crypto::DEFAULT_PROBE_REPLAY_WINDOW_SECS
    );

    let vault = VaultConfig::default();
    assert!(vault.enforce_mode_0600);

    let oauth_json = serde_json::json!({
        "public_base_url": "https://hub.example.com",
        "passphrase_ref": "env:P",
        "jwt_secret_ref": "env:J",
        "csrf_secret_ref": "env:C"
    });
    let oauth: OAuth21Config = serde_json::from_value(oauth_json).unwrap();
    assert!(!oauth.enabled);
    assert_eq!(
        oauth.allowed_scopes,
        vec!["mcp:tools", "mcp:nmem", "mcp:ov"]
    );
    assert_eq!(oauth.access_token_ttl_secs, 86_400);
    assert_eq!(oauth.refresh_token_ttl_days, 90);
    assert_eq!(oauth.state_file, PathBuf::from("./data/oauth-state.json"));
}
