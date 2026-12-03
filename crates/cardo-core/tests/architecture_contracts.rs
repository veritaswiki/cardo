//! Architecture & security contract tests for `cardo-core`.

use cardo_core::config::{CardoConfig, SecretRef, diff_configs};
use cardo_core::crypto::{
    DEFAULT_PROBE_REPLAY_WINDOW_SECS, ReplayGuard, sha256_hex, sign_probe_payload,
    verify_probe_payload,
};
use cardo_core::exec::{run_cmd, run_cmd_with_allowlist};
use cardo_core::module::{
    Capability, CapabilityGuard, ModuleManifest, SandboxGuard, SlotKind, generate_ed25519_keypair,
    sign_ed25519_hex, sign_manifest_hex, verify_ed25519_hex, verify_manifest_signature,
};
use cardo_core::redact::{
    compile_extra_patterns, redact_json_value, redact_text, redact_text_with_extra,
};
use cardo_core::update::{
    IdleGateConfig, IdleGateDecision, IdleGateInput, apply_delta, apply_delta_to_staged_file,
    build_update_http_client, create_delta, evaluate_idle_gate, rollback_from_bak,
    stage_and_swap_binary,
};

#[test]
fn cardo_example_yaml_loads_validates_and_projects_primitives() {
    let raw = include_str!("../../../cardo.example.yaml");
    let cfg = CardoConfig::load_from_yaml_str(raw).expect("cardo.example.yaml must validate");
    assert_eq!(cfg.version, 1);
    assert_eq!(cfg.server.bind_host, "127.0.0.1");
    assert_eq!(cfg.ai_pipe.mcp_profiles.len(), 3);
    assert_eq!(cfg.ai_pipe.model_aliases.len(), 2);

    let endpoints = cfg.to_endpoints();
    assert!(!endpoints.is_empty());
    let policies = cfg.to_policies();
    assert!(policies.iter().any(|p| p.id == "nmem-ro" && p.read_only));
    assert!(policies.iter().any(|p| p.id == "model_contracts"));
}

#[test]
fn cardo_core_has_no_axum_or_rusqlite_dependency() {
    let manifest = include_str!("../Cargo.toml");
    assert!(
        !manifest.contains("axum"),
        "cardo-core MUST NOT depend on axum"
    );
    assert!(
        !manifest.contains("rusqlite"),
        "cardo-core MUST NOT depend on rusqlite"
    );
}

#[test]
fn config_rejects_plaintext_secrets_wildcard_binds_and_conflicts() {
    let base_raw = include_str!("../../../cardo.example.yaml");
    let base = CardoConfig::load_from_yaml_str(base_raw).unwrap();

    // 1. Plaintext secret rejected
    let mut bad_secret = base.clone();
    bad_secret.identity.admin_bearer_token = Some(SecretRef::new("plaintext_raw_token_001"));
    let rep = bad_secret.validate_report();
    assert!(!rep.valid);
    assert!(
        rep.errors
            .iter()
            .any(|e| e.contains("identity.admin_bearer_token"))
    );

    // 2. Wildcard bind rejected
    for wildcard in ["0.0.0.0", "::", "[::]", "*"] {
        let mut bad_bind = base.clone();
        bad_bind.server.bind_host = wildcard.to_string();
        assert!(
            bad_bind.validate().is_err(),
            "wildcard bind {wildcard} must fail"
        );
    }

    // 3. Duplicate MCP profile path & duplicate ingress route host+path rejected
    let mut dup_profile = base.clone();
    let cloned_prof = dup_profile.ai_pipe.mcp_profiles[0].clone();
    dup_profile.ai_pipe.mcp_profiles.push(cloned_prof);
    let rep_prof = dup_profile.validate_report();
    assert!(!rep_prof.valid);
    assert!(rep_prof.errors.iter().any(|e| e.contains("duplicate")));

    let mut dup_route = base.clone();
    let mut r2 = dup_route.ingress.routes[0].clone();
    r2.id = "hub-duplicate".to_string();
    dup_route.ingress.routes.push(r2);
    let rep_route = dup_route.validate_report();
    assert!(!rep_route.valid);
    assert!(
        rep_route
            .errors
            .iter()
            .any(|e| e.contains("duplicate ingress route for host"))
    );

    // 4. Unknown upstream reference rejected
    let mut bad_ref = base.clone();
    bad_ref.ai_pipe.model_aliases[0].upstream_id = "nonexistent-upstream".to_string();
    assert!(bad_ref.validate().is_err());

    // 5. Invalid idle window rejected
    let mut bad_window = base.clone();
    bad_window.update.idle_window_start = "25:99".to_string();
    assert!(bad_window.validate().is_err());
}

#[test]
fn config_diff_computes_added_removed_changed_and_validation() {
    let base_raw = include_str!("../../../cardo.example.yaml");
    let old = CardoConfig::load_from_yaml_str(base_raw).unwrap();
    let mut new = old.clone();

    new.server.port = 19090;
    new.ai_pipe.mcp_profiles.pop(); // remove search-lite
    new.vault.named_secrets.insert(
        "extra_ref".to_string(),
        SecretRef::new("env:CARDO_EXTRA_REF"),
    );

    let diff = diff_configs(&old, &new);
    assert!(diff.valid);
    assert_ne!(diff.old_sha256, diff.new_sha256);
    assert!(diff.changed.iter().any(|c| c.path == "server.port"));
    assert!(
        diff.removed
            .iter()
            .any(|r| r.path.contains("ai_pipe.mcp_profiles") && r.path.contains("search-lite"))
    );
    assert!(
        diff.added
            .iter()
            .any(|a| a.path == "vault.named_secrets.extra_ref")
    );

    // Invalid candidate reports valid=false with errors
    let mut invalid = new.clone();
    invalid.server.bind_host = "0.0.0.0".to_string();
    let bad_diff = diff_configs(&old, &invalid);
    assert!(!bad_diff.valid);
    assert!(!bad_diff.errors.is_empty());
}

#[test]
fn ed25519_payload_and_manifest_reject_single_bit_tamper() {
    let (sk, pk_hex) = generate_ed25519_keypair();
    let payload = b"cardo-release-artifact-bytes-v0.1.0";
    let sig_hex = sign_ed25519_hex(&sk, payload);

    verify_ed25519_hex(&pk_hex, payload, &sig_hex).expect("valid signature must pass");

    // Flip 1 bit in payload
    let mut tampered_payload = payload.to_vec();
    tampered_payload[0] ^= 0x01;
    assert!(verify_ed25519_hex(&pk_hex, &tampered_payload, &sig_hex).is_err());

    // Manifest signing & 1-bit tamper check
    let mut manifest = ModuleManifest {
        id: "market.example.custom-pipe".into(),
        version: "0.2.0".into(),
        slot: SlotKind::AiPipe,
        sha256: sha256_hex(payload),
        ed25519_sig: String::new(),
        capabilities: vec![Capability::InspectTraffic, Capability::EnforceToolPolicy],
        description: "Signed custom AI pipe module".into(),
        builtin: false,
    };
    manifest.ed25519_sig = sign_manifest_hex(&sk, &manifest);
    verify_manifest_signature(&pk_hex, &manifest).expect("valid manifest signature must pass");

    // Tamper 1 capability (privilege escalation attempt)
    let mut escalated = manifest.clone();
    escalated.capabilities.push(Capability::ApplyConfig);
    assert!(verify_manifest_signature(&pk_hex, &escalated).is_err());

    // Default Deny-All capability guard check
    let guard = CapabilityGuard::from_manifest(&manifest);
    assert!(guard.check_capability(Capability::InspectTraffic).is_ok());
    assert!(guard.check_capability(Capability::ApplyConfig).is_err());
}

#[test]
fn qbsdiff_delta_roundtrip_verifies_sha256_and_ed25519_and_rejects_tamper() {
    let (sk, pk_hex) = generate_ed25519_keypair();
    let mut old_bin = vec![0x41u8; 64 * 1024];
    for (i, b) in old_bin.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let mut new_bin = old_bin.clone();
    for b in &mut new_bin[1024..2048] {
        *b ^= 0x5A;
    }
    new_bin.extend_from_slice(b"cardo-v0.2.0-trailer");

    let delta = create_delta(&old_bin, &new_bin).expect("create_delta must succeed");
    assert!(delta.len() < new_bin.len());

    let new_sha = sha256_hex(&new_bin);
    let target_sig = sign_ed25519_hex(&sk, &new_bin);
    let delta_sig = sign_ed25519_hex(&sk, &delta);

    let patched = apply_delta(
        &old_bin,
        &delta,
        &new_sha,
        &pk_hex,
        &target_sig,
        Some(&delta_sig),
    )
    .expect("verified delta apply must succeed");
    assert_eq!(patched, new_bin);

    // 1-bit tampered delta fails BEFORE writing staged file
    let mut bad_delta = delta.clone();
    let last = bad_delta.len() - 1;
    bad_delta[last] ^= 0x01;
    let tmp = tempfile::tempdir().unwrap();
    let staged_bad = tmp.path().join("cardo.bad.staged");
    assert!(
        apply_delta_to_staged_file(
            &old_bin,
            &bad_delta,
            &staged_bad,
            new_bin.len() as u64,
            &new_sha,
            &pk_hex,
            &target_sig,
            Some(&delta_sig),
        )
        .is_err()
    );
    assert!(
        !staged_bad.exists(),
        "failed delta apply must not commit staged file to disk"
    );

    // Valid staged apply + atomic swap + rollback_from_bak
    let target_bin = tmp.path().join("cardo");
    let staged_ok = tmp.path().join("cardo.ok.staged");
    std::fs::write(&target_bin, &old_bin).unwrap();
    apply_delta_to_staged_file(
        &old_bin,
        &delta,
        &staged_ok,
        new_bin.len() as u64,
        &new_sha,
        &pk_hex,
        &target_sig,
        Some(&delta_sig),
    )
    .unwrap();
    let bak = stage_and_swap_binary(&staged_ok, &target_bin).unwrap();
    assert_eq!(std::fs::read(&target_bin).unwrap(), new_bin);
    assert_eq!(std::fs::read(&bak).unwrap(), old_bin);

    rollback_from_bak(&target_bin).unwrap();
    assert_eq!(std::fs::read(&target_bin).unwrap(), old_bin);

    // Proxy-enabled client builder
    assert!(build_update_http_client("cardo/0.1.0", Some("socks5h://127.0.0.1:7891")).is_ok());
}

#[test]
fn idle_gate_enforces_all_conditions_and_midnight_wraparound() {
    let normal_cfg = IdleGateConfig {
        window_start_hhmm: "03:00".into(),
        window_end_hhmm: "05:00".into(),
        min_idle_secs: 120,
    };

    // Allowed when all conditions hold
    let ok_decision = evaluate_idle_gate(
        &normal_cfg,
        &IdleGateInput {
            active_streams: 0,
            idle_for_secs: 180,
            config_tx_active: false,
            now_hhmm: "03:30".into(),
        },
    )
    .unwrap();
    assert_eq!(ok_decision, IdleGateDecision::Allowed);

    // Deferred when active_streams > 0
    let busy_streams = evaluate_idle_gate(
        &normal_cfg,
        &IdleGateInput {
            active_streams: 2,
            idle_for_secs: 180,
            config_tx_active: false,
            now_hhmm: "03:30".into(),
        },
    )
    .unwrap();
    assert!(
        matches!(busy_streams, IdleGateDecision::Deferred { ref reasons } if reasons.iter().any(|r| r.contains("active_streams=2")))
    );

    // Deferred when outside window
    let outside = evaluate_idle_gate(
        &normal_cfg,
        &IdleGateInput {
            active_streams: 0,
            idle_for_secs: 300,
            config_tx_active: false,
            now_hhmm: "14:00".into(),
        },
    )
    .unwrap();
    assert!(
        matches!(outside, IdleGateDecision::Deferred { ref reasons } if reasons.iter().any(|r| r.contains("outside_idle_window")))
    );

    // Deferred when idle_for_secs < min_idle_secs or config_tx_active
    let too_recent = evaluate_idle_gate(
        &normal_cfg,
        &IdleGateInput {
            active_streams: 0,
            idle_for_secs: 30,
            config_tx_active: true,
            now_hhmm: "03:30".into(),
        },
    )
    .unwrap();
    match too_recent {
        IdleGateDecision::Deferred { reasons } => {
            assert!(reasons.iter().any(|r| r.contains("idle_for_secs")));
            assert!(
                reasons
                    .iter()
                    .any(|r| r.contains("config_transaction_active"))
            );
        }
        IdleGateDecision::Allowed => panic!("expected Deferred"),
    }

    // Midnight wrap-around window: 23:00 .. 05:00
    let wrap_cfg = IdleGateConfig {
        window_start_hhmm: "23:00".into(),
        window_end_hhmm: "05:00".into(),
        min_idle_secs: 60,
    };
    assert_eq!(
        evaluate_idle_gate(
            &wrap_cfg,
            &IdleGateInput {
                active_streams: 0,
                idle_for_secs: 60,
                config_tx_active: false,
                now_hhmm: "23:45".into(),
            }
        )
        .unwrap(),
        IdleGateDecision::Allowed
    );
    assert_eq!(
        evaluate_idle_gate(
            &wrap_cfg,
            &IdleGateInput {
                active_streams: 0,
                idle_for_secs: 60,
                config_tx_active: false,
                now_hhmm: "02:15".into(),
            }
        )
        .unwrap(),
        IdleGateDecision::Allowed
    );
    assert!(matches!(
        evaluate_idle_gate(
            &wrap_cfg,
            &IdleGateInput {
                active_streams: 0,
                idle_for_secs: 60,
                config_tx_active: false,
                now_hhmm: "12:00".into(),
            }
        )
        .unwrap(),
        IdleGateDecision::Deferred { .. }
    ));
}

#[test]
fn redactor_strips_jwt_bearer_keys_emails_pem_headers_and_query_tokens() {
    let jwt = [
        "eyJhbGciOiJSUzI1NiJ9",
        "eyJzdWIiOiJ1c2VyXzEyMyJ9",
        "signaturePartXYZ12345",
    ]
    .join(".");
    let bearer = ["Bearer ", "tok_secret_abcdef12345"].concat();
    let sk = ["sk", "-", "proj1234567890abcdef"].concat();
    let ghp = ["ghp", "_", "1234567890abcdefghij1234"].concat();
    let gho = ["gho", "_", "1234567890abcdefghij5678"].concat();
    let xox = ["xoxb", "-", "1234567890-abcdef1234"].concat();
    let cf = ["cf", "_", "abcdef1234567890"].concat();
    let aiza = ["AIza", "SyA1234567890abcdefghijklmno"].concat();
    let email = ["operator", "cardo.example"].join("@");
    let query = ["GET /cb?", "token=", "query_secret_987", "&ok=1"].concat();
    let cookie_hdr = ["Cookie: ", "session_id=cookie_val_555"].concat();
    let pem = [
        "-----BEGIN ",
        "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQ\n-----END ",
        "PRIVATE KEY-----",
    ]
    .concat();

    let raw = format!(
        "{cookie_hdr}\n{jwt} {bearer} {sk} {ghp} {gho} {xox} {cf} {aiza} {email} {query}\n{pem}\nCUSTOM_SECRET_ABCD12345678"
    );

    let extra = compile_extra_patterns(&["CUSTOM_SECRET_[A-Z0-9]{12,}".to_string()]).unwrap();
    let clean = redact_text_with_extra(&raw, &extra);

    for leaked in [
        "signaturePartXYZ12345",
        "tok_secret_abcdef12345",
        "proj1234567890abcdef",
        "1234567890abcdefghij1234",
        "1234567890abcdefghij5678",
        "abcdef1234",
        "abcdef1234567890",
        "SyA1234567890abcdefghijklmno",
        "operator@cardo.example",
        "query_secret_987",
        "cookie_val_555",
        "MIIEvQIBADANBgkqhkiG9w0BAQ",
        "CUSTOM_SECRET_ABCD12345678",
    ] {
        assert!(
            !clean.contains(leaked),
            "expected '{leaked}' to be redacted in: {clean}"
        );
    }
    assert!(clean.contains("[REDACTED_JWT]"));
    assert!(clean.contains("[REDACTED_EMAIL]"));
    assert!(clean.contains("[REDACTED_PRIVATE_KEY]"));
    assert!(clean.contains("[REDACTED_CUSTOM]"));
    assert!(clean.contains("&ok=1"));

    // Baseline redact_text & redact_json_value
    assert!(redact_text(&email).contains("[REDACTED_EMAIL]"));
    let mut obj = serde_json::json!({
        "authorization": bearer,
        "nested": { "msg": query }
    });
    redact_json_value(&mut obj);
    assert_eq!(obj["authorization"], "[REDACTED]");
    assert!(
        !obj["nested"]["msg"]
            .as_str()
            .unwrap()
            .contains("query_secret_987")
    );
}

#[test]
fn hmac_probe_signature_enforces_300s_window_replay_and_tamper_checks() {
    let secret = b"cardo-probe-test-hmac-key";
    let body = br#"{"node_id":"edge-1","uptime_secs":1234}"#;
    let now = 1_760_000_000i64;
    let nonce = "nonce-001";

    let sig = sign_probe_payload(secret, now - 60, nonce, body).unwrap();
    verify_probe_payload(
        secret,
        now - 60,
        nonce,
        body,
        &sig,
        now,
        DEFAULT_PROBE_REPLAY_WINDOW_SECS,
    )
    .expect("signature within 300s must pass");

    // Expired (> 300s) rejected
    let old_sig = sign_probe_payload(secret, now - 301, "nonce-old", body).unwrap();
    assert!(
        verify_probe_payload(
            secret,
            now - 301,
            "nonce-old",
            body,
            &old_sig,
            now,
            DEFAULT_PROBE_REPLAY_WINDOW_SECS
        )
        .is_err()
    );

    // Tampered body rejected
    let mut tampered = body.to_vec();
    tampered[0] = b' ';
    assert!(
        verify_probe_payload(
            secret,
            now - 60,
            nonce,
            &tampered,
            &sig,
            now,
            DEFAULT_PROBE_REPLAY_WINDOW_SECS
        )
        .is_err()
    );

    // ReplayGuard rejects second submission of same (timestamp, nonce)
    let guard = ReplayGuard::new(DEFAULT_PROBE_REPLAY_WINDOW_SECS);
    guard
        .verify_and_record(secret, now - 60, nonce, body, &sig, now)
        .expect("first submission succeeds");
    assert!(
        guard
            .verify_and_record(secret, now - 60, nonce, body, &sig, now)
            .is_err(),
        "replayed probe payload must be rejected"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn exec_run_cmd_enforces_allowlist_forbids_shell_and_times_out() {
    assert!(run_cmd("sh", &["-c", "echo bad"], None, 2).await.is_err());
    assert!(run_cmd("/bin/sh", &["-c", "id"], None, 2).await.is_err());
    assert!(run_cmd("cat", &["/etc/hostname"], None, 2).await.is_err());

    let uname_out = run_cmd("uname", &["-s"], None, 5).await.unwrap();
    assert_eq!(uname_out.status_code, 0);
    assert!(!uname_out.stdout.trim().is_empty());

    let timeout_err = run_cmd_with_allowlist("sleep", &["5"], None, 1, &["sleep"])
        .await
        .unwrap_err();
    assert!(timeout_err.to_string().contains("timed out"));
}
