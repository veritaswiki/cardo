use super::*;
use crate::crypto::{generate_ed25519_keypair, sha256_hex, sign_ed25519_hex};
use chrono::{Duration, Utc};
use semver::Version;

#[test]
fn stable_release_selector_skips_drafts_and_prereleases() {
    let releases = vec![
        ReleaseInfo {
            tag_name: "v0.3.0-rc.1".into(),
            draft: false,
            prerelease: true,
            assets: vec![],
        },
        ReleaseInfo {
            tag_name: "v0.4.0".into(),
            draft: true,
            prerelease: false,
            assets: vec![],
        },
        ReleaseInfo {
            tag_name: "v0.2.0".into(),
            draft: false,
            prerelease: false,
            assets: vec![],
        },
        ReleaseInfo {
            tag_name: "v0.1.5".into(),
            draft: false,
            prerelease: false,
            assets: vec![],
        },
    ];
    let (rel, ver) = select_latest_stable_release(&releases, None).unwrap();
    assert_eq!(rel.tag_name, "v0.2.0");
    assert_eq!(ver, Version::new(0, 2, 0));
    assert!(parse_stable_semver("0.2.0-beta.1").is_err());

    let (exact, exact_ver) = select_latest_stable_release(&releases, Some(" v0.1.5 ")).unwrap();
    assert_eq!(exact.tag_name, "v0.1.5");
    assert_eq!(exact_ver, Version::new(0, 1, 5));
    assert!(select_latest_stable_release(&releases, Some("v0.4.0")).is_err());
    assert!(select_latest_stable_release(&releases, Some("v0.3.0-rc.1")).is_err());
    assert!(select_latest_stable_release(&[], None).is_err());
}

#[test]
fn merge_signed_manifests_deduplicates_sorts_and_rejects_mismatches() {
    assert!(merge_signed_manifests(&[]).is_err());

    let t1 = Utc::now() - Duration::minutes(5);
    let t2 = Utc::now();
    let m1 = SignedReleaseManifest {
        schema_version: 1,
        version: "0.3.0".into(),
        tag: "v0.3.0".into(),
        published_at: t1,
        artifacts: vec![SignedReleaseArtifact {
            component: "cardo-probe".into(),
            platform: "linux-amd64".into(),
            asset_name: "cardo-probe-old".into(),
            size: 100,
            sha256: "a".repeat(64),
            ed25519_sig: "b".repeat(128),
        }],
        deltas: vec![SignedReleaseDelta {
            component: "cardo".into(),
            platform: "linux-amd64".into(),
            asset_name: "delta-old".into(),
            from_version: "0.2.0".into(),
            from_sha256: "ABCDEF".to_string(),
            patch_size: 10,
            patch_sha256: "1".repeat(64),
            patch_ed25519_sig: "2".repeat(128),
            to_size: 100,
            to_sha256: "3".repeat(64),
            to_ed25519_sig: "4".repeat(128),
        }],
    };
    let m2 = SignedReleaseManifest {
        schema_version: 1,
        version: "0.3.0".into(),
        tag: "v0.3.0".into(),
        published_at: t2,
        artifacts: vec![
            SignedReleaseArtifact {
                component: "cardo-probe".into(),
                platform: "linux-amd64".into(),
                asset_name: "cardo-probe-new".into(),
                size: 105,
                sha256: "c".repeat(64),
                ed25519_sig: "d".repeat(128),
            },
            SignedReleaseArtifact {
                component: "cardo".into(),
                platform: "linux-arm64".into(),
                asset_name: "cardo-arm64".into(),
                size: 200,
                sha256: "e".repeat(64),
                ed25519_sig: "f".repeat(128),
            },
        ],
        deltas: vec![SignedReleaseDelta {
            component: "cardo".into(),
            platform: "linux-amd64".into(),
            asset_name: "delta-new".into(),
            from_version: "0.2.0".into(),
            from_sha256: "abcdef".to_string(),
            patch_size: 12,
            patch_sha256: "5".repeat(64),
            patch_ed25519_sig: "6".repeat(128),
            to_size: 105,
            to_sha256: "7".repeat(64),
            to_ed25519_sig: "8".repeat(128),
        }],
    };

    let merged = merge_signed_manifests(&[m1.clone(), m2]).unwrap();
    assert_eq!(merged.published_at, t2);
    assert_eq!(merged.artifacts.len(), 2);
    assert_eq!(merged.artifacts[0].component, "cardo");
    assert_eq!(merged.artifacts[1].asset_name, "cardo-probe-new");
    assert_eq!(merged.deltas.len(), 1);
    assert_eq!(merged.deltas[0].asset_name, "delta-new");

    let mut mismatched = m1.clone();
    mismatched.version = "0.4.0".into();
    assert!(merge_signed_manifests(&[m1, mismatched]).is_err());
}

#[test]
fn apply_delta_roundtrip_and_tamper_rejection() {
    let (signing_key, pubkey_hex) = generate_ed25519_keypair();
    let old_bytes = b"cardo-binary-v0.2.0-payload-0123456789abcdef";
    let new_bytes = b"cardo-binary-v0.3.0-payload-fedcba9876543210-extra";
    let delta = create_delta(old_bytes, new_bytes).unwrap();
    let target_sha = sha256_hex(new_bytes);
    let target_sig = sign_ed25519_hex(&signing_key, new_bytes);
    let delta_sig = sign_ed25519_hex(&signing_key, &delta);

    let patched = apply_delta(
        old_bytes,
        &delta,
        &target_sha,
        &pubkey_hex,
        &target_sig,
        Some(&delta_sig),
    )
    .unwrap();
    assert_eq!(patched, new_bytes);

    assert!(apply_delta(old_bytes, &delta, "short", &pubkey_hex, &target_sig, None).is_err());
    assert!(
        apply_delta(
            old_bytes,
            &delta,
            &"z".repeat(64),
            &pubkey_hex,
            &target_sig,
            None
        )
        .is_err()
    );

    let mut tampered_delta = delta.clone();
    if let Some(last) = tampered_delta.last_mut() {
        *last ^= 0xff;
    }
    assert!(
        apply_delta(
            old_bytes,
            &tampered_delta,
            &target_sha,
            &pubkey_hex,
            &target_sig,
            Some(&delta_sig),
        )
        .is_err()
    );

    let dir = tempfile::tempdir().unwrap();
    let bad_staged = dir.path().join("bad.staged");
    assert!(
        apply_delta_to_staged_file(
            old_bytes,
            &delta,
            &bad_staged,
            new_bytes.len() as u64 + 1,
            &target_sha,
            &pubkey_hex,
            &target_sig,
            Some(&delta_sig),
        )
        .is_err()
    );
    assert!(!bad_staged.exists());

    let ok_staged = dir.path().join("ok.staged");
    apply_delta_to_staged_file(
        old_bytes,
        &delta,
        &ok_staged,
        new_bytes.len() as u64,
        &target_sha,
        &pubkey_hex,
        &target_sig,
        Some(&delta_sig),
    )
    .unwrap();
    assert_eq!(std::fs::read(&ok_staged).unwrap(), new_bytes);
}

#[test]
fn idle_gate_and_hhmm_boundary_and_wraparound_cases() {
    assert_eq!(parse_hhmm("00:00").unwrap(), 0);
    assert_eq!(parse_hhmm("23:59").unwrap(), 23 * 60 + 59);
    for invalid in ["", "3:00", "03:0", "24:00", "23:60", "ab:cd", "0300"] {
        assert!(parse_hhmm(invalid).is_err(), "expected err for {invalid:?}");
    }

    assert!(is_within_idle_window(120, 60, 60));
    assert!(is_within_idle_window(23 * 60 + 30, 23 * 60, 5 * 60));
    assert!(is_within_idle_window(4 * 60 + 59, 23 * 60, 5 * 60));
    assert!(!is_within_idle_window(5 * 60, 23 * 60, 5 * 60));

    let cfg = IdleGateConfig {
        window_start_hhmm: "23:00".into(),
        window_end_hhmm: "05:00".into(),
        min_idle_secs: 120,
    };
    let ok = evaluate_idle_gate(
        &cfg,
        &IdleGateInput {
            active_streams: 0,
            idle_for_secs: 120,
            config_tx_active: false,
            now_hhmm: "02:30".into(),
        },
    )
    .unwrap();
    assert_eq!(ok, IdleGateDecision::Allowed);

    let deferred = evaluate_idle_gate(
        &cfg,
        &IdleGateInput {
            active_streams: 3,
            idle_for_secs: 10,
            config_tx_active: true,
            now_hhmm: "12:00".into(),
        },
    )
    .unwrap();
    match deferred {
        IdleGateDecision::Deferred { reasons } => assert_eq!(reasons.len(), 4),
        IdleGateDecision::Allowed => panic!("expected Deferred decision"),
    }
}

#[test]
fn http_client_supports_socks5h_and_http_proxies() {
    assert!(build_update_http_client("cardo/0.1.0", None).is_ok());
    assert!(build_update_http_client("cardo/0.1.0", Some("socks5h://127.0.0.1:1080")).is_ok());
    assert!(build_update_http_client("cardo/0.1.0", Some("http://127.0.0.1:8080")).is_ok());
    assert!(build_update_http_client("cardo/0.1.0", Some("ftp://127.0.0.1:21")).is_err());

    let bad_proxy_err =
        build_update_http_client("cardo/0.1.0", Some("not a url?token=secretval999")).unwrap_err();
    assert!(!bad_proxy_err.to_string().contains("secretval999"));

    assert!(is_loopback_host("localhost"));
    assert!(is_loopback_host("127.0.0.1"));
    assert!(is_loopback_host("127.0.0.2"));
    assert!(is_loopback_host("::1"));
    assert!(is_loopback_host("[::1]"));
    assert!(!is_loopback_host("example.com"));
    assert!(!is_loopback_host("192.0.2.10"));

    assert!(validate_update_url("https://api.github.com/repos/example-org/cardo/releases").is_ok());
    assert!(validate_update_url("http://127.0.0.1:8080/releases").is_ok());
    let bad_err = validate_update_url("http://example.com/dl?token=secretval999").unwrap_err();
    assert!(!bad_err.to_string().contains("secretval999"));
}

#[test]
fn atomic_swap_and_rollback_from_bak_work_on_tempfiles() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("cardo");
    let staged = dir.path().join("cardo.staged");
    std::fs::write(&target, b"binary-v1").unwrap();
    std::fs::write(&staged, b"binary-v2").unwrap();

    let bak = stage_and_swap_binary(&staged, &target).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"binary-v2");
    assert_eq!(std::fs::read(&bak).unwrap(), b"binary-v1");

    rollback_from_bak(&target).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"binary-v1");
}
