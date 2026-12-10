use super::*;
use crate::crypto::{generate_ed25519_keypair, sha256_hex};
use std::collections::BTreeSet;

const ALL_CAPABILITIES: [Capability; 14] = [
    Capability::ReadConfig,
    Capability::ProposeConfig,
    Capability::ApplyConfig,
    Capability::ReadSecretsRef,
    Capability::ReadTelemetry,
    Capability::ReadLogs,
    Capability::WriteLogs,
    Capability::InspectTraffic,
    Capability::ModifyHeaders,
    Capability::EnforceToolPolicy,
    Capability::RouteModels,
    Capability::NetworkProbe,
    Capability::ReadTailscale,
    Capability::ManageUpdate,
];

fn sample_manifest() -> ModuleManifest {
    ModuleManifest {
        id: "builtin-portal".into(),
        version: "0.1.0".into(),
        slot: SlotKind::Portal,
        sha256: sha256_hex(b"builtin-portal"),
        ed25519_sig: String::new(),
        capabilities: vec![Capability::ReadConfig, Capability::NetworkProbe],
        description: "portal".into(),
        builtin: true,
    }
}

#[test]
fn bagua_slots_are_eight_unique_match_serde_and_dual_involutive() {
    let all = SlotKind::all();
    assert_eq!(all.len(), 8);

    let unique: BTreeSet<SlotKind> = all.into_iter().collect();
    assert_eq!(unique.len(), 8);

    for slot in all {
        assert_eq!(slot.dual().dual(), slot);
        assert_ne!(slot.dual(), slot);

        let serialized = serde_json::to_string(&slot).expect("serialize SlotKind");
        assert_eq!(serialized, format!("\"{}\"", slot.as_str()));

        let roundtrip: SlotKind = serde_json::from_str(&serialized).expect("deserialize SlotKind");
        assert_eq!(roundtrip, slot);
    }
}

#[test]
fn capability_bits_are_distinct_via_single_cap_guard_isolation() {
    for &granted in &ALL_CAPABILITIES {
        let mut manifest = sample_manifest();
        manifest.capabilities = vec![granted];
        let guard = CapabilityGuard::from_manifest(&manifest);

        assert_eq!(guard.granted_capabilities(), &[granted]);
        for &candidate in &ALL_CAPABILITIES {
            let res = guard.check_capability(candidate);
            if candidate == granted {
                assert!(res.is_ok());
            } else {
                let err = res.expect_err("unrelated capability must be denied");
                assert_eq!(err.required, candidate);
                assert_eq!(err.module_id, manifest.id);
                assert_eq!(err.slot, manifest.slot);
            }
        }
    }
}

#[test]
fn capability_guard_deny_all_and_dedup_sort_and_display() {
    let guard = CapabilityGuard::deny_all("third-party-mod", SlotKind::Portal);
    assert_eq!(guard.module_id(), "third-party-mod");
    assert_eq!(guard.slot(), SlotKind::Portal);
    assert!(guard.granted_capabilities().is_empty());

    for &cap in &ALL_CAPABILITIES {
        assert!(guard.check_capability(cap).is_err());
    }

    let violation = guard
        .check_capability(Capability::ApplyConfig)
        .expect_err("ApplyConfig must be denied");
    assert_eq!(
        violation.to_string(),
        "capability 'ApplyConfig' denied for module 'third-party-mod' in slot 'Portal'"
    );

    let mut manifest = sample_manifest();
    manifest.capabilities = vec![
        Capability::ManageUpdate,
        Capability::ReadConfig,
        Capability::NetworkProbe,
        Capability::ReadConfig,
        Capability::ManageUpdate,
    ];
    let allowed = CapabilityGuard::from_manifest(&manifest);
    assert_eq!(
        allowed.granted_capabilities(),
        &[
            Capability::ReadConfig,
            Capability::NetworkProbe,
            Capability::ManageUpdate,
        ]
    );
    assert!(allowed.check_capability(Capability::ReadConfig).is_ok());
    assert!(allowed.check_capability(Capability::NetworkProbe).is_ok());
    assert!(allowed.check_capability(Capability::ManageUpdate).is_ok());
    assert!(allowed.check_capability(Capability::ApplyConfig).is_err());
}

#[test]
fn canonical_manifest_bytes_is_deterministic_prefixed_and_invariant() {
    let base = sample_manifest();
    let bytes_a = canonical_manifest_bytes(&base);
    let bytes_b = canonical_manifest_bytes(&base);
    assert_eq!(bytes_a, bytes_b);
    assert!(bytes_a.starts_with(b"cardo-manifest-v1:"));

    let mut reordered = base.clone();
    reordered.capabilities = vec![
        Capability::NetworkProbe,
        Capability::ReadConfig,
        Capability::NetworkProbe,
    ];
    reordered.ed25519_sig = "deadbeef".into();
    assert_eq!(canonical_manifest_bytes(&reordered), bytes_a);
}

#[test]
fn manifest_signature_roundtrip_and_structural_validation() {
    let (signing_key, pubkey_hex) = generate_ed25519_keypair();
    let mut manifest = sample_manifest();
    manifest.ed25519_sig = sign_manifest_hex(&signing_key, &manifest);

    verify_manifest_signature(&pubkey_hex, &manifest).expect("valid signature must verify");

    for bad_id in ["", "   \t\n"] {
        let mut m = manifest.clone();
        m.id = bad_id.into();
        let err =
            verify_manifest_signature(&pubkey_hex, &m).expect_err("whitespace-only id must fail");
        assert!(
            err.to_string()
                .contains("module manifest id must not be empty")
        );
    }

    for bad_version in ["", " \t "] {
        let mut m = manifest.clone();
        m.version = bad_version.into();
        let err = verify_manifest_signature(&pubkey_hex, &m)
            .expect_err("whitespace-only version must fail");
        assert!(
            err.to_string()
                .contains("module manifest version must not be empty")
        );
    }

    for bad_sha in [
        "a".repeat(63),
        "a".repeat(65),
        "g".repeat(64),
        "é".repeat(32),
    ] {
        let mut m = manifest.clone();
        m.sha256 = bad_sha;
        let err = verify_manifest_signature(&pubkey_hex, &m).expect_err("invalid sha256 must fail");
        assert!(
            err.to_string()
                .contains("module manifest sha256 must be 64 hex characters")
        );
    }
}

#[test]
fn manifest_signature_rejects_tampered_fields_and_bad_crypto() {
    let (signing_key, pubkey_hex) = generate_ed25519_keypair();
    let mut manifest = sample_manifest();
    manifest.ed25519_sig = sign_manifest_hex(&signing_key, &manifest);

    let tampered_cases: [fn(&mut ModuleManifest); 7] = [
        |m| m.id = "other-mod".into(),
        |m| m.version = "0.2.0".into(),
        |m| m.slot = SlotKind::AiPipe,
        |m| m.sha256 = sha256_hex(b"tampered-binary"),
        |m| m.capabilities.push(Capability::ApplyConfig),
        |m| m.description = "tampered".into(),
        |m| m.builtin = !m.builtin,
    ];

    for mutate in tampered_cases {
        let mut tampered = manifest.clone();
        mutate(&mut tampered);
        assert!(verify_manifest_signature(&pubkey_hex, &tampered).is_err());
    }

    let (_, other_pubkey_hex) = generate_ed25519_keypair();
    assert!(verify_manifest_signature(&other_pubkey_hex, &manifest).is_err());
    assert!(verify_manifest_signature("not-hex", &manifest).is_err());
    assert!(verify_manifest_signature("abcd", &manifest).is_err());

    let mut corrupted = manifest.clone();
    let mut chars: Vec<char> = corrupted.ed25519_sig.chars().collect();
    if let Some(first) = chars.first_mut() {
        *first = if *first == '0' { '1' } else { '0' };
    }
    corrupted.ed25519_sig = chars.into_iter().collect();
    assert!(verify_manifest_signature(&pubkey_hex, &corrupted).is_err());

    let mut empty_sig = manifest.clone();
    empty_sig.ed25519_sig.clear();
    assert!(verify_manifest_signature(&pubkey_hex, &empty_sig).is_err());
}

#[test]
fn slot_health_and_lifecycle_serde_roundtrip() {
    assert_eq!(SlotHealth::default(), SlotHealth::Healthy);

    let health_cases = [
        (SlotHealth::Healthy, true, r#"{"status":"healthy"}"#),
        (
            SlotHealth::Degraded {
                reason: "high latency".into(),
            },
            false,
            r#"{"status":"degraded","reason":"high latency"}"#,
        ),
        (
            SlotHealth::Unhealthy {
                reason: "timeout".into(),
            },
            false,
            r#"{"status":"unhealthy","reason":"timeout"}"#,
        ),
    ];

    for (health, expected_healthy, expected_json) in health_cases {
        assert_eq!(health.is_healthy(), expected_healthy);
        let json = serde_json::to_string(&health).expect("serialize SlotHealth");
        assert_eq!(json, expected_json);
        let decoded: SlotHealth = serde_json::from_str(&json).expect("deserialize SlotHealth");
        assert_eq!(decoded, health);
    }

    assert_eq!(SlotLifecycleState::default(), SlotLifecycleState::Active);

    let lifecycle_cases = [
        (SlotLifecycleState::Active, r#""active""#),
        (SlotLifecycleState::Staging, r#""staging""#),
        (SlotLifecycleState::Draining, r#""draining""#),
        (SlotLifecycleState::RolledBack, r#""rolled_back""#),
        (SlotLifecycleState::Disabled, r#""disabled""#),
    ];

    for (state, expected_json) in lifecycle_cases {
        let json = serde_json::to_string(&state).expect("serialize SlotLifecycleState");
        assert_eq!(json, expected_json);
        let decoded: SlotLifecycleState =
            serde_json::from_str(&json).expect("deserialize SlotLifecycleState");
        assert_eq!(decoded, state);
    }
}
