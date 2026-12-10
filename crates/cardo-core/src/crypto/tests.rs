use super::*;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;

#[test]
fn constant_time_equality_sha256_and_pkce_s256_work() {
    assert!(constant_time_eq(b"secret-1", b"secret-1"));
    assert!(!constant_time_eq(b"secret-1", b"secret-2"));
    assert!(!constant_time_eq(b"short", b"longer"));
    assert!(constant_time_str_eq("token-abc", "token-abc"));
    assert!(!constant_time_str_eq("token-abc", "token-abd"));

    assert_eq!(hex::encode(sha256_digest(b"cardo")), sha256_hex(b"cardo"));
    assert_eq!(
        pkce_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    let encoded = base64url_encode(b"cardo-hub");
    assert_eq!(
        base64url_decode(&format!("  {encoded}\n")).unwrap(),
        b"cardo-hub"
    );
    assert!(base64url_decode("not-valid!!!").is_err());
}

#[test]
fn dir_0700_and_file_0600_helpers_enforce_modes_and_reject_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let secure_dir = dir.path().join("vault");
    ensure_dir_0700(&secure_dir).unwrap();
    let secret_file = secure_dir.join("cred.token");
    write_file_0600(&secret_file, b"placeholder").unwrap();
    verify_mode_0600(&secret_file).unwrap();

    assert!(atomic_write_file_mode(Path::new("/"), b"x", 0o600).is_err());

    let big_file = secure_dir.join("big.bin");
    let big_payload = vec![0x5au8; 131_072 + 17];
    write_file_0600(&big_file, &big_payload).unwrap();
    let (h, len) = sha256_file(&big_file).unwrap();
    assert_eq!(len, big_payload.len() as u64);
    assert_eq!(h, sha256_hex(&big_payload));
    assert!(sha256_file(&secure_dir.join("missing.bin")).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dmode = std::fs::metadata(&secure_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700);
        std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(verify_mode_0600(&secret_file).is_err());
        std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o4600)).unwrap();
        assert!(verify_mode_0600(&secret_file).is_err());
        set_file_0600(&secret_file).unwrap();
        verify_mode_0600(&secret_file).unwrap();

        let exec_file = secure_dir.join("bin.out");
        atomic_write_file_mode(&exec_file, b"exec", 0o755).unwrap();
        let emode = std::fs::metadata(&exec_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(emode, 0o755);

        let link_target = secure_dir.join("target.txt");
        std::fs::write(&link_target, b"target").unwrap();
        std::fs::set_permissions(&link_target, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link_path = secure_dir.join("cred.link");
        std::os::unix::fs::symlink(&link_target, &link_path).unwrap();
        assert!(set_file_0600(&link_path).is_err());
        assert!(verify_mode_0600(&link_path).is_err());

        let dir_link = dir.path().join("vault-link");
        std::os::unix::fs::symlink(&secure_dir, &dir_link).unwrap();
        assert!(ensure_dir_0700(&dir_link).is_err());
    }
}

#[test]
fn ed25519_random_hmac_and_bounded_replay_guard_work() {
    let (sk, pk_hex) = generate_ed25519_keypair();
    let sig = sign_ed25519_hex(&sk, b"cardo-release-payload");
    verify_ed25519_hex(&pk_hex, b"cardo-release-payload", &sig).unwrap();
    assert!(verify_ed25519_hex(&pk_hex, b"tampered", &sig).is_err());
    assert!(verify_ed25519_pubkey_hex("zzzz").is_err());
    assert!(verify_ed25519_pubkey_hex(&hex::encode([0u8; 31])).is_err());
    assert!(verify_ed25519_hex(&pk_hex, b"x", &hex::encode([0u8; 63])).is_err());

    let r1 = random_base64url(24);
    let r2 = random_base64url(24);
    assert_eq!(base64url_decode(&r1).unwrap().len(), 24);
    assert_ne!(r1, r2);

    let mac1 = hmac_sha256_b64url(b"k1", b"msg");
    let mac2 = hmac_sha256_b64url(b"k1", b"msg");
    let mac3 = hmac_sha256_b64url(b"k2", b"msg");
    assert_eq!(mac1, mac2);
    assert_ne!(mac1, mac3);

    let guard = ReplayGuard::with_max_entries(300, 3);
    let probe_key = b"probe-signing-key";
    let body = b"{}";
    let now = 1_760_000_000i64;
    for i in 0..5i64 {
        let ts = now + i;
        let nonce = format!("n-{i}");
        let s = sign_probe_payload(probe_key, ts, &nonce, body).unwrap();
        guard
            .verify_and_record(probe_key, ts, &nonce, body, &s, now + 4)
            .unwrap();
    }
    assert_eq!(guard.seen_len(), 3);
    let recent_sig = sign_probe_payload(probe_key, now + 4, "n-4", body).unwrap();
    assert!(
        guard
            .verify_and_record(probe_key, now + 4, "n-4", body, &recent_sig, now + 4)
            .is_err()
    );

    guard.set_window_secs(0);
    assert_eq!(guard.window_secs(), 1);
    guard.set_window_secs(10);
    assert_eq!(guard.window_secs(), 10);
    let old_sig = sign_probe_payload(probe_key, now - 30, "n-skew", body).unwrap();
    assert!(
        guard
            .verify_and_record(probe_key, now - 30, "n-skew", body, &old_sig, now)
            .is_err()
    );
}

#[test]
fn replay_guard_concurrent_and_nonce_boundary_checks() {
    let guard = Arc::new(ReplayGuard::with_max_entries(300, 8));
    let probe_key = b"probe-signing-key";
    let body = b"{}";
    let now = 1_760_000_000i64;

    assert!(sign_probe_payload(b"", now, "n1", body).is_err());
    assert!(sign_probe_payload(probe_key, now, "bad.nonce", body).is_err());
    let oversized = "a".repeat(MAX_REPLAY_NONCE_BYTES + 1);
    assert!(
        guard
            .verify_and_record(probe_key, now, &oversized, body, "00", now)
            .is_err()
    );
    for bad_nonce in [
        "",
        "   ",
        "bad\nnonce",
        "bad\rnonce",
        "bad\0nonce",
        "bad\tnonce",
    ] {
        assert!(
            guard
                .verify_and_record(probe_key, now, bad_nonce, body, "00", now)
                .is_err()
        );
    }
    assert_eq!(guard.seen_len(), 0);

    let max_valid = "n".repeat(MAX_REPLAY_NONCE_BYTES);
    let valid_sig = sign_probe_payload(probe_key, now, &max_valid, body).unwrap();
    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let g = Arc::clone(&guard);
        let b = Arc::clone(&barrier);
        let n = max_valid.clone();
        let s = valid_sig.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            g.verify_and_record(probe_key, now, &n, body, &s, now)
                .is_ok()
        }));
    }
    let ok_count = handles
        .into_iter()
        .map(|h| h.join().unwrap_or(false))
        .filter(|ok| *ok)
        .count();
    assert_eq!(ok_count, 1);
    assert_eq!(guard.seen_len(), 1);
}

#[test]
fn argon2id_password_hashing_bounds_and_prefixed_tokens_work() {
    let phc1 = hash_password_argon2id("correct horse battery staple").unwrap();
    let phc2 = hash_password_argon2id("correct horse battery staple").unwrap();
    assert!(phc1.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    assert_ne!(phc1, phc2);
    assert!(verify_password_argon2id(
        "correct horse battery staple",
        &phc1
    ));
    assert!(verify_password_argon2id(
        "correct horse battery staple",
        &phc2
    ));
    assert!(!verify_password_argon2id("wrong password", &phc1));
    assert!(!verify_password_argon2id("", &phc1));
    assert!(!verify_password_argon2id(
        "correct horse battery staple",
        "not-a-phc-hash"
    ));
    assert!(hash_password_argon2id("").is_err());
    assert!(hash_password_argon2id(&"a".repeat(1025)).is_err());

    let downgraded_alg = phc1.replacen("$argon2id$", "$argon2i$", 1);
    assert!(!verify_password_argon2id(
        "correct horse battery staple",
        &downgraded_alg
    ));
    let downgraded_cost = phc1.replacen("m=19456,t=2,p=1", "m=8,t=1,p=1", 1);
    assert!(!verify_password_argon2id(
        "correct horse battery staple",
        &downgraded_cost
    ));
    let extreme_cost = phc1.replacen("m=19456,t=2,p=1", "m=4194304,t=100,p=1", 1);
    assert!(!verify_password_argon2id(
        "correct horse battery staple",
        &extreme_cost
    ));

    let empty_tok = generate_prefixed_token("");
    assert_eq!(empty_tok.len(), 43);
    let dash_tok = generate_prefixed_token("cardo-");
    assert!(dash_tok.starts_with("cardo-"));
    assert_eq!(dash_tok.len(), "cardo-".len() + 43);

    let pat_a = generate_prefixed_token("cardo_pat");
    let pat_b = generate_prefixed_token("cardo_pat_");
    assert!(pat_a.starts_with("cardo_pat_"));
    assert!(pat_b.starts_with("cardo_pat_"));
    assert!(!pat_b.starts_with("cardo_pat__"));
    assert_eq!(pat_a.len(), "cardo_pat_".len() + 43);
    assert_ne!(pat_a, pat_b);

    let digest = hash_token_sha256_hex(&pat_a);
    assert_eq!(digest.len(), 64);
    assert_eq!(digest, sha256_hex(pat_a.as_bytes()));
}
