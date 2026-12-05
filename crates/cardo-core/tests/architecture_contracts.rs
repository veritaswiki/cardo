//! Architecture & security contract tests for `cardo-core`.

use cardo_core::config::{CardoConfig, SecretRef, diff_configs};
use cardo_core::crypto::{
    DEFAULT_PROBE_REPLAY_WINDOW_SECS, ReplayGuard, generate_ed25519_keypair, sha256_hex,
    sign_ed25519_hex, sign_probe_payload, verify_ed25519_hex, verify_probe_payload,
};
use cardo_core::exec::{MAX_TIMEOUT_SECS, run_cmd, run_cmd_with_allowlist};
use cardo_core::module::{
    Capability, CapabilityGuard, ModuleManifest, SandboxGuard, SlotKind, sign_manifest_hex,
    verify_manifest_signature,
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

#[tokio::test(flavor = "current_thread")]
async fn exec_run_cmd_rejects_path_spoofing_dangerous_envs_and_invalid_timeouts() {
    for spoofed in [
        "/tmp/evil/uname",
        "./uname",
        "sub/uname",
        "/usr/bin/./uname",
        "/usr/bin/../bin/uname",
        "/usr/bin/uname/",
    ] {
        assert!(
            run_cmd(spoofed, &["-s"], None, 5).await.is_err(),
            "spoofed path '{spoofed}' must be rejected"
        );
    }

    assert!(
        run_cmd_with_allowlist("uname", &["-s"], None, 5, &[])
            .await
            .is_err(),
        "empty allowlist must be rejected"
    );
    assert!(
        run_cmd_with_allowlist("tool", &[], None, 5, &["/opt/app/tool"])
            .await
            .is_err(),
        "path allowlist entry must not match bare program name"
    );

    let secret_val = "DO_NOT_LEAK_ENV_VALUE_12345";
    for bad_key in ["ld_preload", "LD_LIBRARY_PATH", "BASH_ENV", "", "BAD=KEY"] {
        let mut envs = std::collections::HashMap::new();
        envs.insert(bad_key.to_string(), secret_val.to_string());
        let err = run_cmd("uname", &["-s"], Some(&envs), 5)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            !err.contains(secret_val),
            "error for env key '{bad_key}' must not leak value: {err}"
        );
    }

    let mut nul_envs = std::collections::HashMap::new();
    nul_envs.insert("LC_ALL".to_string(), format!("{secret_val}\0x"));
    let nul_err = run_cmd("uname", &["-s"], Some(&nul_envs), 5)
        .await
        .unwrap_err()
        .to_string();
    assert!(!nul_err.contains(secret_val));

    assert!(run_cmd("uname", &["-s"], None, 0).await.is_err());
    assert!(
        run_cmd("uname", &["-s"], None, MAX_TIMEOUT_SECS + 1)
            .await
            .is_err()
    );

    let mut safe_envs = std::collections::HashMap::new();
    safe_envs.insert("LC_ALL".to_string(), "C".to_string());
    let ok = run_cmd("uname", &["-s"], Some(&safe_envs), 1)
        .await
        .unwrap();
    assert_eq!(ok.status_code, 0);
}

// ---------------------------------------------------------------------------
// Enforceable Workspace Architecture Governance Gates
// ---------------------------------------------------------------------------

fn workspace_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve workspace root")
}

fn collect_rs_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read directory {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("read dir entry").path();
        if path.is_dir() {
            files.extend(collect_rs_files(&path));
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            files.push(path);
        }
    }
    files.sort();
    files
}

/// Advances past a Rust string literal (`"..."`, `b"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`)
/// or character literal (`'a'`, `'\''`, `'\u{...}'`) starting at byte index `i`.
/// Returns `Some(end_index)` when `i` starts a literal, or `None` otherwise (e.g. lifetimes `'a`).
fn skip_rust_literal(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    if i >= len {
        return None;
    }

    let is_ident_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let prev_is_ident = i > 0 && is_ident_byte(bytes[i - 1]);

    // Raw string literals: `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`
    if !prev_is_ident {
        let r_pos = if bytes[i] == b'r' {
            Some(i)
        } else if matches!(bytes[i], b'b' | b'c') && i + 1 < len && bytes[i + 1] == b'r' {
            Some(i + 1)
        } else {
            None
        };
        if let Some(rp) = r_pos {
            let mut j = rp + 1;
            while j < len && bytes[j] == b'#' {
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                let hashes = j - (rp + 1);
                j += 1;
                while j < len {
                    if bytes[j] == b'"' {
                        let mut k = j + 1;
                        let mut matched = 0;
                        while matched < hashes && k < len && bytes[k] == b'#' {
                            matched += 1;
                            k += 1;
                        }
                        if matched == hashes {
                            return Some(k);
                        }
                    }
                    j += 1;
                }
                return Some(len);
            }
        }
    }

    // Normal / byte / C string literals: `"..."`, `b"..."`, `c"..."`
    let quote_pos = if bytes[i] == b'"' {
        Some(i)
    } else if !prev_is_ident
        && matches!(bytes[i], b'b' | b'c')
        && i + 1 < len
        && bytes[i + 1] == b'"'
    {
        Some(i + 1)
    } else {
        None
    };
    if let Some(qp) = quote_pos {
        let mut j = qp + 1;
        while j < len {
            if bytes[j] == b'\\' {
                j = (j + 2).min(len);
            } else if bytes[j] == b'"' {
                return Some(j + 1);
            } else {
                j += 1;
            }
        }
        return Some(len);
    }

    // Byte / char literals (`'{'`, `'}'`, `'\''`, `'\u{7b}'`, `b'{'`), distinguishing lifetimes (`'a`).
    let char_pos = if bytes[i] == b'\'' {
        Some(i)
    } else if !prev_is_ident && bytes[i] == b'b' && i + 1 < len && bytes[i + 1] == b'\'' {
        Some(i + 1)
    } else {
        None
    };
    if let Some(cp) = char_pos {
        if cp + 1 < len && bytes[cp + 1] == b'\\' {
            let mut j = cp + 2;
            while j < len {
                if bytes[j] == b'\'' {
                    return Some(j + 1);
                }
                if bytes[j] == b'\n' {
                    break;
                }
                j += 1;
            }
        } else if cp + 1 < len
            && let Ok(rest) = std::str::from_utf8(&bytes[cp + 1..])
            && let Some(ch) = rest.chars().next()
        {
            let close = cp + 1 + ch.len_utf8();
            if ch != '\n' && ch != '\'' && close < len && bytes[close] == b'\'' {
                return Some(close + 1);
            }
        }
    }

    None
}

/// Replaces `// ...` and nested `/* ... */` comments with spaces (preserving `\n`
/// so byte offsets map 1:1 to original 1-based line numbers), while skipping
/// string and char literals verbatim.
fn strip_rust_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut i = 0;

    while i < len {
        if let Some(end) = skip_rust_literal(bytes, i) {
            out.extend_from_slice(&bytes[i..end]);
            i = end;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            out.extend_from_slice(b"  ");
            i += 2;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    out.extend_from_slice(b"  ");
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    out.extend_from_slice(b"  ");
                    i += 2;
                } else {
                    out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                }
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8(out).expect("valid UTF-8 after stripping comments")
}

/// Matches a `#[cfg(test)]` attribute (allowing arbitrary whitespace) starting at `i`.
fn match_cfg_test_attr(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    if i + 2 > len || bytes[i] != b'#' {
        return None;
    }
    let mut j = i + 1;
    while j < len && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if j >= len || bytes[j] != b'[' {
        return None;
    }
    let bracket_start = j;
    let mut depth = 1usize;
    j += 1;
    while j < len && depth > 0 {
        if let Some(end) = skip_rust_literal(bytes, j) {
            j = end;
            continue;
        }
        if bytes[j] == b'[' {
            depth += 1;
        } else if bytes[j] == b']' {
            depth -= 1;
        }
        j += 1;
    }
    if depth != 0 {
        return None;
    }
    let inner = std::str::from_utf8(&bytes[bracket_start + 1..j - 1]).ok()?;
    let compact: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
    if compact == "cfg(test)" {
        Some(j)
    } else {
        None
    }
}

/// Skips any following outer attributes `#[...]` and whitespace starting at `i`.
fn skip_outer_attrs_and_ws(bytes: &[u8], mut i: usize) -> usize {
    let len = bytes.len();
    loop {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < len && bytes[i] == b'#' {
            let mut j = i + 1;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < len && bytes[j] == b'[' {
                let mut depth = 1usize;
                j += 1;
                while j < len && depth > 0 {
                    if let Some(end) = skip_rust_literal(bytes, j) {
                        j = end;
                        continue;
                    }
                    if bytes[j] == b'[' {
                        depth += 1;
                    } else if bytes[j] == b']' {
                        depth -= 1;
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        break;
    }
    i
}

/// Returns production Rust source with all comments (`//`, `/* ... */`) and
/// `#[cfg(test)]` items masked to spaces (preserving `\n` for exact 1-based line
/// numbers). Brace counting ignores `{`, `}`, and `;` inside string and char literals.
fn production_rust_source(source: &str) -> String {
    let no_comments = strip_rust_comments(source);
    let bytes = no_comments.as_bytes();
    let len = bytes.len();
    let mut out = bytes.to_vec();
    let mut i = 0;

    while i < len {
        if let Some(end) = skip_rust_literal(bytes, i) {
            i = end;
            continue;
        }
        if let Some(after_attr) = match_cfg_test_attr(bytes, i) {
            let mut j = skip_outer_attrs_and_ws(bytes, after_attr);
            let mut depth = 0usize;
            let mut saw_open = false;
            while j < len {
                if let Some(end) = skip_rust_literal(bytes, j) {
                    j = end;
                    continue;
                }
                match bytes[j] {
                    b'{' => {
                        depth += 1;
                        saw_open = true;
                        j += 1;
                    }
                    b'}' => {
                        depth = depth.saturating_sub(1);
                        j += 1;
                        if saw_open && depth == 0 {
                            break;
                        }
                    }
                    b';' if !saw_open => {
                        j += 1;
                        break;
                    }
                    _ => {
                        j += 1;
                    }
                }
            }
            for b in &mut out[i..j] {
                if *b != b'\n' {
                    *b = b' ';
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }

    String::from_utf8(out).expect("valid UTF-8 after stripping #[cfg(test)] items")
}

/// Replaces string and character literal contents with spaces (preserving `\n`)
/// so identifier/path regex scans never false-positive on literal text.
fn mask_rust_literals(source: &str) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = bytes.to_vec();
    let mut i = 0;
    while i < len {
        if let Some(end) = skip_rust_literal(bytes, i) {
            for b in &mut out[i..end] {
                if *b != b'\n' {
                    *b = b' ';
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    String::from_utf8(out).expect("valid UTF-8 after masking literals")
}

fn line_number_at(source: &str, byte_offset: usize) -> usize {
    1 + source[..byte_offset.min(source.len())]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
}

/// Finds the byte span `(fn_start, body_end)` of `fn <fn_name>(...) { ... }` in
/// comment-stripped Rust source using literal-aware brace balancing.
fn find_fn_body_span(prod_source: &str, fn_name: &str) -> Option<(usize, usize)> {
    let re = regex::Regex::new(&format!(r"\bfn\s+{}\b", regex::escape(fn_name)))
        .expect("compile fn span regex");
    let m = re.find(prod_source)?;
    let bytes = prod_source.as_bytes();
    let len = bytes.len();
    let mut i = m.end();
    let mut depth = 0usize;
    let mut saw_open = false;

    while i < len {
        if let Some(end) = skip_rust_literal(bytes, i) {
            i = end;
            continue;
        }
        match bytes[i] {
            b'{' => {
                depth += 1;
                saw_open = true;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
                if saw_open && depth == 0 {
                    return Some((m.start(), i));
                }
            }
            b';' if !saw_open => return None,
            _ => i += 1,
        }
    }
    None
}

const BAGUA_SLOTS: [(&str, &str); 8] = [
    ("identity", "DefaultIdentity"),
    ("vault_ref", "DefaultVaultRef"),
    ("ingress", "DefaultIngress"),
    ("mesh", "DefaultMesh"),
    ("ai_pipe", "DefaultAiPipe"),
    ("portal", "DefaultPortal"),
    ("ledger", "DefaultLedger"),
    ("control_mcp", "DefaultControlMcp"),
];

fn scan_bagua_slot_violations(slot: &str, display_path: &str, source: &str) -> Vec<String> {
    let prod = production_rust_source(source);
    let masked = mask_rust_literals(&prod);

    let sibling_mods: Vec<&str> = BAGUA_SLOTS
        .iter()
        .filter_map(|(m, _)| (*m != slot).then_some(*m))
        .collect();
    let sibling_defaults: Vec<&str> = BAGUA_SLOTS
        .iter()
        .filter_map(|(m, d)| (*m != slot).then_some(*d))
        .collect();

    let mut violations = Vec::new();

    // 1. Direct `crate::` / `super::` / `super::super::` sibling module or `Default<Slot>` references.
    let direct_re = regex::Regex::new(&format!(
        r"\b(?:crate|super)\s*::\s*(?:super\s*::\s*)*(?:{}|{})\b",
        sibling_mods.join("|"),
        sibling_defaults.join("|"),
    ))
    .expect("compile Bagua direct cross-slot regex");
    for m in direct_re.find_iter(&masked) {
        let line_no = line_number_at(&masked, m.start());
        violations.push(format!(
            "{display_path}:{line_no}: slot '{slot}' must not import/reference sibling slot ({})",
            m.as_str().split_whitespace().collect::<Vec<_>>().join(" ")
        ));
    }

    // 2. Multi-line / nested grouped `use crate::{...}` and `use super::{...}` imports.
    let group_start_re = regex::Regex::new(r"\buse\s+(?:crate|super(?:\s*::\s*super)*)\s*::\s*\{")
        .expect("compile grouped use prefix regex");
    let group_member_re = regex::Regex::new(&format!(
        r"\b(?:{}|{})\b",
        sibling_mods.join("|"),
        sibling_defaults.join("|"),
    ))
    .expect("compile grouped member regex");
    let masked_bytes = masked.as_bytes();
    for start_match in group_start_re.find_iter(&masked) {
        let open_brace = start_match.end() - 1;
        let mut i = open_brace + 1;
        let mut depth = 1usize;
        while i < masked_bytes.len() && depth > 0 {
            if masked_bytes[i] == b'{' {
                depth += 1;
            } else if masked_bytes[i] == b'}' {
                depth -= 1;
            }
            i += 1;
        }
        let group_body = &masked[open_brace..i];
        for member in group_member_re.find_iter(group_body) {
            let abs_offset = open_brace + member.start();
            let line_no = line_number_at(&masked, abs_offset);
            violations.push(format!(
                "{display_path}:{line_no}: slot '{slot}' must not import sibling '{}' via grouped use",
                member.as_str()
            ));
        }
    }

    // 3. Any standalone concrete sibling `Default<Slot>` reference (e.g. via crate-root re-export).
    let default_re = regex::Regex::new(&format!(r"\b(?:{})\b", sibling_defaults.join("|")))
        .expect("compile sibling Default* regex");
    for m in default_re.find_iter(&masked) {
        let line_no = line_number_at(&masked, m.start());
        violations.push(format!(
            "{display_path}:{line_no}: slot '{slot}' must not reference concrete sibling type '{}'",
            m.as_str()
        ));
    }

    violations
}

fn scan_kernel_redaction_violations(rel_path: &str, source: &str) -> (Vec<String>, bool) {
    let prod = production_rust_source(source);
    let masked = mask_rust_literals(&prod);

    let raw_api_err_re =
        regex::Regex::new(r"\bApiEnvelope\s*(?:::\s*<(?:[^<>]|<[^<>]*>)*>)?\s*::\s*err\b")
            .expect("compile raw ApiEnvelope::err regex");
    let raw_redact_text_re =
        regex::Regex::new(r"\bredact_text\b").expect("compile raw redact_text regex");

    let fail_closed_span = if rel_path == "crates/cardo-kernel/src/api/mod.rs" {
        find_fn_body_span(&prod, "fail_closed_not_found")
    } else {
        None
    };

    let mut violations = Vec::new();
    let mut saw_fail_closed_static_err = false;

    for m in raw_redact_text_re.find_iter(&masked) {
        let line_no = line_number_at(&masked, m.start());
        violations.push(format!(
            "{rel_path}:{line_no}: direct `redact_text` forbidden in kernel api/proxy (use `http_util::scrub_text`)"
        ));
    }

    for m in raw_api_err_re.find_iter(&masked) {
        if let Some((span_start, span_end)) = fail_closed_span
            && m.start() >= span_start
            && m.end() <= span_end
            && prod[span_start..span_end].contains("\"route not found\"")
        {
            saw_fail_closed_static_err = true;
            continue;
        }
        let line_no = line_number_at(&masked, m.start());
        violations.push(format!(
            "{rel_path}:{line_no}: raw `ApiEnvelope::err` forbidden in kernel api/proxy (use `http_util::api_err`)"
        ));
    }

    (violations, saw_fail_closed_static_err)
}

#[test]
fn workspace_crate_dag_and_lint_guardrails_stay_acyclic() {
    let root = workspace_root();

    let root_toml =
        std::fs::read_to_string(root.join("Cargo.toml")).expect("read workspace Cargo.toml");
    assert!(
        !root_toml.contains("unused_workspace_dependencies = \"allow\""),
        "root Cargo.toml MUST NOT suppress unused_workspace_dependencies"
    );
    assert!(
        root_toml.contains("unsafe_code = \"forbid\""),
        "root Cargo.toml must forbid unsafe_code"
    );
    assert!(
        root_toml.contains("unwrap_used = \"deny\""),
        "root Cargo.toml must deny unwrap_used"
    );
    assert!(
        root_toml.contains("disallowed_methods = \"deny\""),
        "root Cargo.toml must deny disallowed_methods"
    );
    assert!(
        !root_toml.contains("rt-multi-thread"),
        "root workspace tokio dependency MUST NOT enable rt-multi-thread globally (keep cardo-probe minimal)"
    );

    let checks: [(&str, &[&str]); 4] = [
        (
            "crates/cardo-core/Cargo.toml",
            &[
                "axum",
                "rusqlite",
                "rust-embed",
                "cardo-modules",
                "cardo-kernel",
                "cardo-probe",
            ],
        ),
        (
            "crates/cardo-modules/Cargo.toml",
            &[
                "axum",
                "rusqlite",
                "rust-embed",
                "cardo-kernel",
                "cardo-probe",
            ],
        ),
        (
            "crates/cardo-probe/Cargo.toml",
            &[
                "axum",
                "rusqlite",
                "rust-embed",
                "cardo-modules",
                "cardo-kernel",
                "rt-multi-thread",
            ],
        ),
        ("crates/cardo-kernel/Cargo.toml", &["cardo-probe"]),
    ];

    for (rel_path, forbidden) in checks {
        let content = std::fs::read_to_string(root.join(rel_path))
            .unwrap_or_else(|e| panic!("failed to read {rel_path}: {e}"));
        for dep in forbidden {
            assert!(
                !content.contains(dep),
                "Workspace DAG violation: {rel_path} MUST NOT reference '{dep}'"
            );
        }
    }
}

#[test]
fn yang_proxy_plane_has_zero_yin_store_sqlite_or_exec_references() {
    let proxy_dir = workspace_root().join("crates/cardo-kernel/src/proxy");
    let files = collect_rs_files(&proxy_dir);
    assert!(
        !files.is_empty(),
        "expected Rust source files in {}",
        proxy_dir.display()
    );

    let forbidden_re = regex::Regex::new(
        r"\brusqlite\b|\b(?:crate|super)\s*::\s*store\b|\bcardo_core\s*::\s*exec\b",
    )
    .expect("compile Yang proxy isolation regex");
    let mut violations = Vec::new();
    for path in files {
        let content = std::fs::read_to_string(&path).expect("read proxy source file");
        let prod = production_rust_source(&content);
        let masked = mask_rust_literals(&prod);
        for m in forbidden_re.find_iter(&masked) {
            let line_no = line_number_at(&masked, m.start());
            violations.push(format!(
                "{}:{line_no}: forbidden '{}'",
                path.display(),
                m.as_str().split_whitespace().collect::<Vec<_>>().join(" ")
            ));
        }
    }
    assert!(
        violations.is_empty(),
        "Yang proxy isolation violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn bagua_eight_slots_have_zero_cross_slot_production_imports() {
    let src_dir = workspace_root().join("crates/cardo-modules/src");
    let mut violations = Vec::new();

    for (slot, _) in BAGUA_SLOTS {
        let slot_dir = src_dir.join(slot);
        let slot_file = src_dir.join(format!("{slot}.rs"));
        let files = if slot_dir.is_dir() {
            collect_rs_files(&slot_dir)
                .into_iter()
                .filter(|p| p.file_name().and_then(|n| n.to_str()) != Some("tests.rs"))
                .collect::<Vec<_>>()
        } else {
            assert!(
                slot_file.is_file(),
                "expected Bagua slot source at {} or {}",
                slot_dir.display(),
                slot_file.display()
            );
            vec![slot_file]
        };
        assert!(
            !files.is_empty(),
            "expected non-empty production source files for Bagua slot '{slot}'"
        );

        for path in files {
            let content = std::fs::read_to_string(&path).expect("read Bagua slot file");
            let display_path = path.display().to_string();
            violations.extend(scan_bagua_slot_violations(slot, &display_path, &content));
        }
    }

    assert!(
        violations.is_empty(),
        "Bagua 8-slot orthogonality violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn kernel_api_and_proxy_enforce_vault_ref_error_redaction() {
    let root = workspace_root();
    let api_dir = root.join("crates/cardo-kernel/src/api");
    let proxy_dir = root.join("crates/cardo-kernel/src/proxy");

    let mut files = collect_rs_files(&api_dir);
    files.extend(collect_rs_files(&proxy_dir));
    assert!(
        !files.is_empty(),
        "expected files in kernel api/ and proxy/"
    );

    let mut violations = Vec::new();
    let mut saw_fail_closed_static_err = false;

    for path in files {
        let rel = path
            .strip_prefix(&root)
            .expect("relative path")
            .to_string_lossy()
            .replace('\\', "/");
        let content = std::fs::read_to_string(&path).expect("read kernel api/proxy source");
        let (file_violations, saw_static) = scan_kernel_redaction_violations(&rel, &content);
        violations.extend(file_violations);
        saw_fail_closed_static_err |= saw_static;
    }

    assert!(
        saw_fail_closed_static_err,
        "expected static fail_closed_not_found in crates/cardo-kernel/src/api/mod.rs"
    );
    assert!(
        violations.is_empty(),
        "Kernel vault_ref error redaction violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn architecture_scanners_catch_multiline_relative_reexport_and_literal_brace_bypasses() {
    // 1. Multi-line rustfmt grouped `use crate::{ ... }` cross-slot import
    let multiline_group = r#"
use crate::{
    snippets::AiPipeSnippetContext,
    ai_pipe::DefaultAiPipe,
};
"#;
    assert!(
        !scan_bagua_slot_violations("control_mcp", "synthetic.rs", multiline_group).is_empty(),
        "must catch multi-line grouped cross-slot import"
    );

    // 2. Relative `super::` and `super::super::` sibling imports
    assert!(
        !scan_bagua_slot_violations(
            "control_mcp",
            "synthetic.rs",
            "use super::ai_pipe::evaluate_tool_policy;"
        )
        .is_empty(),
        "must catch super::<sibling> import"
    );
    assert!(
        !scan_bagua_slot_violations(
            "identity",
            "synthetic.rs",
            "use super::super::vault_ref::DefaultVaultRef;"
        )
        .is_empty(),
        "must catch super::super::<sibling> import"
    );

    // 3. Crate-root `Default<Slot>` re-export bypass
    assert!(
        !scan_bagua_slot_violations("control_mcp", "synthetic.rs", "use crate::DefaultAiPipe;")
            .is_empty(),
        "must catch crate::Default<Slot> re-export bypass"
    );

    // 4. Unbalanced braces inside string/char literals inside #[cfg(test)] must NOT swallow production code below
    let test_with_braces_then_prod_violation = r##"
#[cfg(test)]
mod tests {
    use crate::vault_ref::DefaultVaultRef;
    fn brace_literals() {
        let _a = "}}}}}}";
        let _b = r#"{{{"#;
        let _c = '}';
        let _d = '{';
    }
}

pub fn prod_after_tests() {
    let _leak = crate::DefaultAiPipe;
}
"##;
    assert!(
        !scan_bagua_slot_violations(
            "control_mcp",
            "synthetic.rs",
            test_with_braces_then_prod_violation
        )
        .is_empty(),
        "must catch production violation after #[cfg(test)] block with brace literals"
    );

    // 5. Same test block WITHOUT production violation must pass cleanly
    let clean_with_brace_literals = r##"
#[cfg(test)]
mod tests {
    use crate::vault_ref::DefaultVaultRef;
    fn brace_literals() {
        let _a = "}}}}}}";
        let _b = r#"{{{"#;
        let _c = '}';
        let _d = '{';
    }
}

pub fn prod_clean() -> &'static str {
    "mentions DefaultAiPipe only inside a string literal"
}
"##;
    assert!(
        scan_bagua_slot_violations("control_mcp", "synthetic.rs", clean_with_brace_literals)
            .is_empty(),
        "must ignore #[cfg(test)] with brace literals and string literals"
    );

    // 6. Multi-line `ApiEnvelope::<...>::\n    err(` bypass in kernel api/proxy
    let multiline_api_err = r#"
pub fn bad_handler() {
    let _ = ApiEnvelope::<Vec<String>>::
        err("code", ErrorClass::Internal, "unredacted");
}
"#;
    let (redaction_violations, _) =
        scan_kernel_redaction_violations("crates/cardo-kernel/src/api/admin.rs", multiline_api_err);
    assert!(
        !redaction_violations.is_empty(),
        "must catch multi-line ApiEnvelope::<...>::err bypass"
    );
}

#[test]
fn outbound_three_lane_classification_and_loopback_proxy_validation() {
    use cardo_core::config::{CardoConfig, OutboundConfig, OutboundLane, classify_outbound_lane};
    use cardo_core::update::{
        SignedReleaseArtifact, SignedReleaseManifest, merge_signed_manifests,
    };

    let cfg = OutboundConfig::default();

    // Lane 1: Loopback & RFC1918 LAN & bypass domains
    assert_eq!(
        classify_outbound_lane("http://127.0.0.1:18088/api/hub", &cfg),
        OutboundLane::LoopbackOrLan
    );
    assert_eq!(
        classify_outbound_lane("http://[::1]:18088/healthz", &cfg),
        OutboundLane::LoopbackOrLan
    );
    assert_eq!(
        classify_outbound_lane("http://localhost:7890/v1", &cfg),
        OutboundLane::LoopbackOrLan
    );
    assert_eq!(
        classify_outbound_lane("http://192.168.1.50:8080/mcp", &cfg),
        OutboundLane::LoopbackOrLan
    );
    assert_eq!(
        classify_outbound_lane("http://10.0.0.12:9000/status", &cfg),
        OutboundLane::LoopbackOrLan
    );
    assert_eq!(
        classify_outbound_lane("http://nas.local:8080", &cfg),
        OutboundLane::LoopbackOrLan
    );

    // Lane 2: Tailscale CGNAT (100.64.0.0/10), Tailscale IPv6 ULA, and *.ts.net
    assert_eq!(
        classify_outbound_lane("http://100.64.0.10:18080/mcp", &cfg),
        OutboundLane::Tailnet
    );
    assert_eq!(
        classify_outbound_lane("http://[fd7a:115c:a1e0::1]:8443/v1", &cfg),
        OutboundLane::Tailnet
    );
    assert_eq!(
        classify_outbound_lane("https://hub-node.tail-example.ts.net/api/hub", &cfg),
        OutboundLane::Tailnet
    );

    // Lane 3: External public hosts
    assert_eq!(
        classify_outbound_lane("https://api.cardo.example/v1/chat/completions", &cfg),
        OutboundLane::External
    );
    assert_eq!(
        classify_outbound_lane("https://api.example.com/v1/models", &cfg),
        OutboundLane::External
    );

    // Loopback-only proxy guard (fail-closed on remote proxy hosts)
    let mut valid_cfg = CardoConfig::default();
    valid_cfg.outbound.external_proxy_url = Some("socks5h://127.0.0.1:7890".to_string());
    valid_cfg.outbound.tailnet_socks_url = Some("socks5h://127.0.0.1:1055".to_string());
    assert!(valid_cfg.validate().is_ok());

    let mut bad_ext = CardoConfig::default();
    bad_ext.outbound.external_proxy_url = Some("socks5h://proxy.example.com:7890".to_string());
    assert!(
        bad_ext.validate().is_err(),
        "non-loopback external_proxy_url must be rejected fail-closed"
    );

    let mut bad_ts = CardoConfig::default();
    bad_ts.outbound.tailnet_socks_url = Some("http://100.64.0.9:1055".to_string());
    assert!(
        bad_ts.validate().is_err(),
        "non-loopback tailnet_socks_url must be rejected fail-closed"
    );

    // Multi-platform manifest merge deduplicates deterministically
    let now = chrono::Utc::now();
    let m1 = SignedReleaseManifest {
        schema_version: 1,
        version: "0.2.0".to_string(),
        tag: "v0.2.0".to_string(),
        published_at: now,
        artifacts: vec![SignedReleaseArtifact {
            component: "cardo".to_string(),
            platform: "linux-x86_64".to_string(),
            asset_name: "cardo-linux-x86_64".to_string(),
            size: 100,
            sha256: "a".repeat(64),
            ed25519_sig: "b".repeat(128),
        }],
        deltas: vec![],
    };
    let m2 = SignedReleaseManifest {
        schema_version: 1,
        version: "0.2.0".to_string(),
        tag: "v0.2.0".to_string(),
        published_at: now,
        artifacts: vec![SignedReleaseArtifact {
            component: "cardo".to_string(),
            platform: "android-aarch64".to_string(),
            asset_name: "cardo-android-aarch64".to_string(),
            size: 90,
            sha256: "c".repeat(64),
            ed25519_sig: "d".repeat(128),
        }],
        deltas: vec![],
    };
    let merged = merge_signed_manifests(&[m1, m2]).expect("merge manifests");
    assert_eq!(merged.artifacts.len(), 2);
    assert_eq!(merged.artifacts[0].platform, "android-aarch64");
    assert_eq!(merged.artifacts[1].platform, "linux-x86_64");
}

#[test]
fn accounts_oauth_config_validation_rbac_and_workspace_resources_guardrails() {
    use cardo_core::config::{
        AccountsConfig, AiUpstreamConfig, AuthSchemeRequirement, ExternalOAuthKind,
        ExternalOAuthProviderConfig, IngressRouteConfig, McpProfileConfig, MeshNodeConfig,
        ModelAliasConfig, PortalGroupConfig, PortalServiceConfig, RegistrationMode,
        UpstreamAuthMode,
    };
    use cardo_core::model::{
        EndpointKind, ExposureKind, WorkspaceResourcesDoc, WorkspaceRole,
        validate_workspace_resources,
    };
    use std::collections::BTreeMap;

    // 1. AccountsConfig defaults remain backward-compatible
    let defaults = AccountsConfig::default();
    assert!(defaults.enabled);
    assert!(!defaults.require_auth);
    assert_eq!(defaults.registration_mode, RegistrationMode::Open);
    assert_eq!(defaults.session_ttl_hours, 168);
    assert!(defaults.oauth_providers.is_empty());

    // 2. Google & GitHub resolved defaults + OIDC explicit URLs
    let google = ExternalOAuthProviderConfig {
        id: "google".to_string(),
        kind: ExternalOAuthKind::Google,
        display_name: None,
        client_id: "example-google-client".to_string(),
        client_secret_ref: SecretRef::new("env:CARDO_GOOGLE_SECRET"),
        authorize_url: None,
        token_url: None,
        userinfo_url: None,
        scopes: Vec::new(),
        proxy_url: Some("http://127.0.0.1:7891".to_string()),
    };
    assert_eq!(google.resolved_display_name(), "Google");
    assert_eq!(
        google.resolved_authorize_url(),
        Some("https://accounts.google.com/o/oauth2/v2/auth")
    );
    assert_eq!(
        google.resolved_token_url(),
        Some("https://oauth2.googleapis.com/token")
    );
    assert_eq!(
        google.resolved_userinfo_url(),
        Some("https://openidconnect.googleapis.com/v1/userinfo")
    );
    assert_eq!(google.resolved_scopes(), vec!["openid", "email", "profile"]);

    let github = ExternalOAuthProviderConfig {
        id: "github".to_string(),
        kind: ExternalOAuthKind::Github,
        display_name: Some("GitHub Enterprise".to_string()),
        client_id: "example-github-client".to_string(),
        client_secret_ref: SecretRef::new("file:/run/secrets/github.secret"),
        authorize_url: None,
        token_url: None,
        userinfo_url: None,
        scopes: Vec::new(),
        proxy_url: None,
    };
    assert_eq!(github.resolved_display_name(), "GitHub Enterprise");
    assert_eq!(
        github.resolved_authorize_url(),
        Some("https://github.com/login/oauth/authorize")
    );
    assert_eq!(
        github.resolved_token_url(),
        Some("https://github.com/login/oauth/access_token")
    );
    assert_eq!(
        github.resolved_userinfo_url(),
        Some("https://api.github.com/user")
    );
    assert_eq!(github.resolved_scopes(), vec!["read:user", "user:email"]);

    let oidc = ExternalOAuthProviderConfig {
        id: "corp-oidc".to_string(),
        kind: ExternalOAuthKind::Oidc,
        display_name: Some("Corp SSO".to_string()),
        client_id: "corp-client".to_string(),
        client_secret_ref: SecretRef::new("env:CARDO_OIDC_SECRET"),
        authorize_url: Some("https://idp.cardo.example/authorize".to_string()),
        token_url: Some("https://idp.cardo.example/token".to_string()),
        userinfo_url: Some("https://idp.cardo.example/userinfo".to_string()),
        scopes: vec!["openid".to_string(), "email".to_string()],
        proxy_url: Some("socks5h://127.0.0.1:7891".to_string()),
    };
    assert_eq!(
        oidc.resolved_authorize_url(),
        Some("https://idp.cardo.example/authorize")
    );

    let mut valid_cfg = CardoConfig::default();
    valid_cfg.identity.accounts.require_auth = true;
    valid_cfg.identity.accounts.public_base_url = Some("https://hub.cardo.example".to_string());
    valid_cfg.identity.accounts.oauth_providers =
        vec![google.clone(), github.clone(), oidc.clone()];
    assert!(valid_cfg.validate().is_ok());

    // 3. Reject plaintext secret, non-loopback proxy, bad slug, duplicate id, missing OIDC URLs
    let mut bad_secret = valid_cfg.clone();
    bad_secret.identity.accounts.oauth_providers[0].client_secret_ref =
        SecretRef::new("raw_plaintext_oauth_secret");
    assert!(bad_secret.validate().is_err());

    let mut bad_proxy = valid_cfg.clone();
    bad_proxy.identity.accounts.oauth_providers[0].proxy_url =
        Some("http://proxy.example.com:7891".to_string());
    assert!(bad_proxy.validate().is_err());

    let mut bad_slug = valid_cfg.clone();
    bad_slug.identity.accounts.oauth_providers[0].id = "Bad Slug!".to_string();
    assert!(bad_slug.validate().is_err());

    let mut dup_provider = valid_cfg.clone();
    dup_provider
        .identity
        .accounts
        .oauth_providers
        .push(google.clone());
    assert!(dup_provider.validate().is_err());

    let mut incomplete_oidc = valid_cfg.clone();
    incomplete_oidc.identity.accounts.oauth_providers[2].userinfo_url = None;
    let oidc_report = incomplete_oidc.validate_report();
    assert!(!oidc_report.valid);
    assert!(
        oidc_report
            .errors
            .iter()
            .any(|e| e.contains("userinfo_url") && e.contains("oidc"))
    );

    let mut zero_ttl = valid_cfg.clone();
    zero_ttl.identity.accounts.session_ttl_hours = 0;
    assert!(zero_ttl.validate().is_err());

    // 4. WorkspaceRole RBAC rank & capabilities
    assert!(WorkspaceRole::Viewer < WorkspaceRole::Member);
    assert!(WorkspaceRole::Member < WorkspaceRole::Admin);
    assert!(WorkspaceRole::Admin < WorkspaceRole::Owner);
    assert!(WorkspaceRole::Owner.can_manage_workspace());
    assert!(WorkspaceRole::Admin.can_manage_workspace());
    assert!(!WorkspaceRole::Member.can_manage_workspace());
    assert!(!WorkspaceRole::Viewer.can_manage_workspace());
    assert!(WorkspaceRole::Member.can_edit_resources());
    assert!(!WorkspaceRole::Viewer.can_edit_resources());
    assert!(WorkspaceRole::Member.can_manage_tokens());
    assert!(!WorkspaceRole::Viewer.can_manage_tokens());
    for role in [
        WorkspaceRole::Owner,
        WorkspaceRole::Admin,
        WorkspaceRole::Member,
        WorkspaceRole::Viewer,
    ] {
        assert_eq!(role.as_str().parse::<WorkspaceRole>().unwrap(), role);
    }

    // 5. WorkspaceResourcesDoc validation
    let valid_doc = WorkspaceResourcesDoc {
        portal_groups: vec![PortalGroupConfig {
            id: "g1".to_string(),
            title: "Group 1".to_string(),
            services: vec![PortalServiceConfig {
                id: "svc1".to_string(),
                name: "Service 1".to_string(),
                local_url: Some("http://127.0.0.1:8080".to_string()),
                tailnet_url: None,
                public_url: Some("https://app.cardo.example".to_string()),
                health_url: None,
                endpoint_id: None,
                labels: BTreeMap::new(),
            }],
        }],
        ai_upstreams: vec![AiUpstreamConfig {
            id: "up1".to_string(),
            kind: EndpointKind::McpUpstream,
            url: "http://127.0.0.1:14242/mcp".to_string(),
            auth_mode: UpstreamAuthMode::BearerInject,
            auth_header: None,
            auth_secret_ref: Some(SecretRef::new("env:CARDO_WS_UP1")),
            disable_keepalive: true,
            timeout_secs: 30,
        }],
        mcp_profiles: vec![McpProfileConfig {
            id: "prof1".to_string(),
            path: "/mcp/ws/one".to_string(),
            upstream_id: "up1".to_string(),
            auth_scheme: AuthSchemeRequirement::StaticBearer,
            read_only: true,
            allow_tools: vec!["memory_search".to_string()],
            deny_tools: Vec::new(),
            write_tool_prefixes: vec!["write_".to_string()],
            strip_headers: Vec::new(),
            inject_headers: BTreeMap::new(),
            max_response_bytes: Some(65536),
            rate_limit_rpm: None,
            resource_name: None,
            scopes: Vec::new(),
        }],
        model_contracts: vec![ModelAliasConfig {
            alias: "cardo/ws-model".to_string(),
            upstream_id: "up1".to_string(),
            upstream_model: "example-v4".to_string(),
            context_window: 128_000,
            max_output_tokens: None,
            allowed_efforts: vec!["low".to_string()],
            denied_efforts: Vec::new(),
            rpm_limit: None,
            daily_budget_usd: None,
            enabled: true,
            phase_note: String::new(),
        }],
        nodes: vec![MeshNodeConfig {
            id: "node1".to_string(),
            display_name: "Node 1".to_string(),
            role: "edge".to_string(),
            tailscale_ip: Some("100.64.0.50".to_string()),
            address: None,
            expected_services: Vec::new(),
        }],
        ingress_routes: vec![IngressRouteConfig {
            id: "route1".to_string(),
            host: "ws.cardo.example".to_string(),
            path_prefix: "/".to_string(),
            exposure: ExposureKind::CloudflarePublic,
            auth_mode: AuthSchemeRequirement::AdminSession,
            target_url: "http://127.0.0.1:18080".to_string(),
            endpoint_id: None,
            track: "primary".to_string(),
        }],
    };
    assert!(validate_workspace_resources(&valid_doc).is_empty());

    let mut bad_doc = valid_doc.clone();
    bad_doc.portal_groups[0].services[0].public_url = Some("javascript:alert(1)".to_string());
    bad_doc.ai_upstreams[0].auth_secret_ref = Some(SecretRef::new("raw-secret-not-allowed"));
    bad_doc.mcp_profiles[0].upstream_id = "missing-up".to_string();
    bad_doc.model_contracts[0].context_window = 0;
    bad_doc.ingress_routes[0].target_url = "https://user:pass@cardo.example/api".to_string();
    let errs = validate_workspace_resources(&bad_doc);
    assert!(errs.iter().any(|e| e.contains("javascript")));
    assert!(errs.iter().any(|e| e.contains("auth_secret_ref")));
    assert!(errs.iter().any(|e| e.contains("unknown upstream_id")));
    assert!(errs.iter().any(|e| e.contains("context_window")));
    assert!(errs.iter().any(|e| e.contains("plaintext credentials")));
}
