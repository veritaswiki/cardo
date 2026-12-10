use super::*;
use chrono::Duration;

fn dummy_principal(subject: &str, scheme: AuthScheme) -> AuthPrincipal {
    AuthPrincipal {
        subject: subject.to_string(),
        scheme,
        scopes: Vec::new(),
        audience: None,
        client_id: None,
    }
}

fn sample_user(disabled: bool) -> UserRow {
    let now = Utc::now();
    UserRow {
        id: "usr_test".to_string(),
        username: "operator".to_string(),
        email: None,
        display_name: "Operator".to_string(),
        avatar_url: None,
        password_hash: None,
        is_superadmin: false,
        disabled,
        created_at: now,
        updated_at: now,
    }
}

fn sample_token(scopes: &[&str]) -> OperatorTokenEntry {
    OperatorTokenEntry {
        token_id: "pat_test".to_string(),
        user_id: "usr_test".to_string(),
        name: "test-token".to_string(),
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        allowed_routes: Vec::new(),
        expires_at: None,
    }
}

fn assert_capabilities(ctx: &CallerContext, read: bool, plan: bool, apply: bool) {
    assert_eq!(ctx.can_read_control_plane(), read);
    assert_eq!(ctx.can_plan_control_plane(), plan);
    assert_eq!(ctx.can_apply_control_plane(), apply);
    assert_eq!(ctx.can_mutate_control_plane(), plan);
}

#[test]
fn caller_context_non_token_capability_truth_table() {
    let open_dev = CallerContext {
        kind: CallerKind::OpenDev,
        principal: dummy_principal("local-dev", AuthScheme::Anonymous),
    };
    assert_capabilities(&open_dev, true, true, true);

    let legacy_admin = CallerContext {
        kind: CallerKind::LegacyAdmin,
        principal: dummy_principal("legacy", AuthScheme::AdminSession),
    };
    assert_capabilities(&legacy_admin, true, true, true);

    let enabled_operator = CallerContext {
        kind: CallerKind::Operator {
            user: sample_user(false),
            session_id: "sid_1".to_string(),
        },
        principal: dummy_principal("user:operator", AuthScheme::AdminSession),
    };
    assert_capabilities(&enabled_operator, true, true, true);

    let disabled_operator = CallerContext {
        kind: CallerKind::Operator {
            user: sample_user(true),
            session_id: "sid_2".to_string(),
        },
        principal: dummy_principal("user:operator", AuthScheme::AdminSession),
    };
    assert_capabilities(&disabled_operator, false, false, false);
}

#[test]
fn caller_context_api_token_capability_truth_table() {
    let cases: &[(&[&str], bool, bool, bool)] = &[
        (&["control:read"], true, false, false),
        (&["control:plan"], true, true, false),
        (&["control:apply"], true, true, true),
        (&["control:read", "control:plan"], true, true, false),
        (&["control:read", "control:apply"], true, true, true),
        (&["mcp:read"], false, false, false),
        (&[], false, false, false),
        (&["*"], true, true, true),
        (&["control:*"], false, false, false),
        (&["control:read:extra"], false, false, false),
        (&["CONTROL:APPLY"], true, true, true),
        (&[" control:apply "], false, false, false),
    ];

    for (scopes, read, plan, apply) in cases {
        let ctx = CallerContext {
            kind: CallerKind::ApiToken {
                token: sample_token(scopes),
            },
            principal: dummy_principal("pat:pat_test", AuthScheme::StaticBearer),
        };
        assert_capabilities(&ctx, *read, *plan, *apply);
    }
}

#[test]
fn should_touch_session_exact_boundaries_and_clock_skew() {
    let now = Utc::now();

    assert!(!should_touch_session(now, now));
    assert!(!should_touch_session(now - Duration::seconds(59), now));
    assert!(!should_touch_session(
        now - Duration::seconds(59) - Duration::milliseconds(999),
        now,
    ));
    assert!(should_touch_session(now - Duration::seconds(60), now));
    assert!(should_touch_session(now - Duration::seconds(61), now));
    assert!(should_touch_session(now - Duration::seconds(120), now));

    assert!(!should_touch_session(now + Duration::seconds(1), now));
    assert!(!should_touch_session(now + Duration::seconds(60), now));
    assert!(!should_touch_session(now + Duration::seconds(3600), now));
}
