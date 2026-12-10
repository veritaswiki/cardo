use super::prefilter::is_sensitive_key_suffix3;
use super::*;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    fn alnum_string(&mut self, count: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut out = String::with_capacity(count);
        for _ in 0..count {
            let idx = self.next_usize(ALPHABET.len());
            if let Some(&b) = ALPHABET.get(idx) {
                out.push(char::from(b));
            }
        }
        out
    }

    fn digits_string(&mut self, count: usize) -> String {
        let mut out = String::with_capacity(count);
        for _ in 0..count {
            let d = b'0' + (self.next_usize(10) as u8);
            out.push(char::from(d));
        }
        out
    }
}

fn synthetic_token(parts: &[&str]) -> String {
    parts.concat()
}

fn synthetic_cred_uri(user: &str, pass: &str, host_path: &str) -> String {
    ["https://", user, ":", pass, "@", host_path].concat()
}

fn build_dynamic_secret(rng: &mut SplitMix64, kind: usize) -> (String, String) {
    let body = rng.alnum_string(24);
    let full = match kind % 8 {
        0 => synthetic_token(&["s", "k", "-", &body]),
        1 => synthetic_token(&["g", "h", "p", "_", &body]),
        2 => synthetic_token(&["cardo", "_pat_", &body]),
        3 => synthetic_token(&["cardo", "_sid_", &body]),
        4 => synthetic_token(&["A", "I", "z", "a", &body]),
        5 => {
            let header = rng.alnum_string(12);
            let sig = rng.alnum_string(12);
            synthetic_token(&["e", "y", "J", &header, ".", "e", "y", "J", &body, ".", &sig])
        }
        6 => synthetic_token(&["Bear", "er ", &body]),
        _ => synthetic_token(&[&body, "@", "example.com"]),
    };
    (full, body)
}

fn build_dynamic_mobile(rng: &mut SplitMix64) -> String {
    let second = char::from(b'3' + (rng.next_usize(7) as u8));
    let tail = rng.digits_string(9);
    format!("1{second}{tail}")
}

fn redact_text_sequential_reference(input: &str) -> String {
    let mut out = input.to_string();
    for (re, repl) in &REDACTOR.patterns {
        out = re.replace_all(&out, *repl).into_owned();
    }
    out
}

#[test]
fn unix_timestamps_preserved_while_mobile_and_email_redacted() {
    let ts_sec = "1700000000";
    let ts_ms = "1700000000123";
    let phone_a = ["138", "1234", "5678"].concat();
    let phone_b = ["186", "9876", "5432"].concat();
    let email = ["ops.user", "@", "example.com"].concat();

    let input = format!("ts={ts_sec} ts_ms={ts_ms} contact={email} phones={phone_a}, {phone_b}");
    let redacted = redact_text(&input);
    let scrubbed = scrub_text(&input);

    assert!(redacted.contains(ts_sec));
    assert!(redacted.contains(ts_ms));
    assert!(!redacted.contains(&phone_a));
    assert!(!redacted.contains(&phone_b));
    assert!(!redacted.contains(&email));
    assert!(redacted.contains("[REDACTED"));

    assert!(scrubbed.contains(ts_sec));
    assert!(scrubbed.contains(ts_ms));
    assert!(!scrubbed.contains(&phone_a));
    assert!(!scrubbed.contains(&phone_b));
    assert!(!scrubbed.contains(&email));
}

#[test]
fn json_values_and_secret_refs_handling() {
    let raw_secret = ["val_", "SecretValueAlpha987654"].concat();
    let pat = synthetic_token(&["cardo", "_pat_", "AbCdEfGhIjKlMnOpQrStUvWx"]);

    let mut payload = serde_json::json!({
        "api_key": raw_secret,
        "token": "env:CARDO_UPSTREAM_TOKEN",
        "client_secret": "file:/run/secrets/upstream_secret",
        "already_redacted": "[REDACTED]",
        "message": format!("auth failed for {pat}"),
        "status": "ok"
    });

    redact_json_value(&mut payload);

    assert_eq!(payload["api_key"], "[REDACTED]");
    assert_eq!(payload["token"], "env:CARDO_UPSTREAM_TOKEN");
    assert_eq!(
        payload["client_secret"],
        "file:/run/secrets/upstream_secret"
    );
    assert_eq!(payload["already_redacted"], "[REDACTED]");
    assert_eq!(payload["status"], "ok");
    assert!(
        !payload["message"]
            .as_str()
            .unwrap_or_default()
            .contains(&pat)
    );
}

#[test]
fn every_sensitive_json_key_redacted_across_text_and_json_formats() {
    let secret = ["s3cr3t", "Payload", "9876543210XyZ"].concat();

    for &key in SENSITIVE_JSON_KEYS {
        let hyphen = key.replace('_', "-");
        let variants = [
            format!(r#"{{"{key}": "{secret}"}}"#),
            format!("{key}={secret}"),
            format!("{hyphen}={secret}"),
            format!("{hyphen}: {secret}"),
            format!(r#"{key}="{secret}""#),
            format!("{key}='{secret}'"),
        ];

        for sample in &variants {
            let out = redact_text(sample);
            assert!(
                !out.contains(&secret),
                "sensitive key `{key}` leaked in `{sample}` -> `{out}`"
            );
            assert_eq!(redact_text(&out), out);
        }

        let mut obj = serde_json::json!({ key: secret.clone() });
        redact_json_value(&mut obj);
        assert_eq!(obj[key], "[REDACTED]", "json key `{key}` not redacted");
    }
}

#[test]
fn prefilter_and_regex_set_match_sequential_reference_bit_for_bit() {
    for key in SENSITIVE_JSON_KEYS.iter().copied().chain([
        "auth",
        "x-api-key",
        "proxy-authorization",
        "set-cookie",
    ]) {
        let b = key.as_bytes();
        assert!(b.len() >= 3, "key '{key}' shorter than 3 bytes");
        let suf = [
            b[b.len() - 3].to_ascii_lowercase(),
            b[b.len() - 2].to_ascii_lowercase(),
            b[b.len() - 1].to_ascii_lowercase(),
        ];
        assert!(
            is_sensitive_key_suffix3(suf),
            "prefilter suffix table missing suffix for key '{key}'"
        );
    }

    let mut rng = SplitMix64(0x5EED_1234_ABCD_9876);
    let mut samples = vec![
        String::new(),
        "GET /healthz status=200 latency_ms=4".to_string(),
        "ts=1700000000 ts_ms=1700000000123 region=us-west".to_string(),
        "中文日志上下文 café данные ok".to_string(),
        format!(
            "phones={}, {}",
            build_dynamic_mobile(&mut rng),
            build_dynamic_mobile(&mut rng)
        ),
    ];

    for kind in 0..8 {
        let (secret, probe) = build_dynamic_secret(&mut rng, kind);
        samples.push(format!("INFO token={secret} ok=true"));
        samples.push(synthetic_cred_uri("svc", &probe, "api.example.com/v1?x=1"));
    }

    for &key in SENSITIVE_JSON_KEYS {
        let val = rng.alnum_string(18);
        samples.push(format!(r#"{{"{key}": "{val}"}}"#));
        samples.push(format!("{}={val}", key.replace('_', "-")));
    }

    for sample in &samples {
        let actual = redact_text(sample);
        let expected = redact_text_sequential_reference(sample);
        assert_eq!(actual, expected, "divergence for input `{sample}`");
        if expected != *sample {
            assert!(
                might_contain_secret(sample),
                "prefilter false negative for `{sample}`"
            );
        }
    }
}

#[test]
fn cardo_pat_and_cardo_sid_tokens_redacted() {
    let pat_body = "AbCdEfGhIjKlMnOpQrStUvWx01234567";
    let sid_body = "0123456789abcdef0123456789abcdef";
    let pat = synthetic_token(&["cardo", "_pat_", pat_body]);
    let sid = synthetic_token(&["cardo", "_sid_", sid_body]);

    let line = format!("auth pat={pat} cookie=cardo_session={sid}");
    let out = redact_text(&line);
    let scrubbed = scrub_text(&line);

    assert!(!out.contains(&pat));
    assert!(!out.contains(pat_body));
    assert!(!out.contains(&sid));
    assert!(!out.contains(sid_body));
    assert!(!scrubbed.contains(pat_body));
    assert!(!scrubbed.contains(sid_body));

    let mut payload = serde_json::json!({
        "note": format!("seen {pat} and {sid}")
    });
    redact_json_value(&mut payload);
    let rendered = payload["note"].as_str().unwrap_or_default();
    assert!(!rendered.contains(pat_body));
    assert!(!rendered.contains(sid_body));
}

#[test]
fn deterministic_utf8_and_secret_fuzz_invariants() {
    let mut rng = SplitMix64(0xC0DE_5EED_2026_0402);
    let prefixes = [
        "INFO route=/v1/chat",
        "中文日志上下文",
        "café résumé naïve",
        "данные_проверка",
        "trace_id=9f8e7d6c status=200",
    ];

    for round in 0..400usize {
        let (secret, probe) = build_dynamic_secret(&mut rng, round);
        let pre = prefixes[rng.next_usize(prefixes.len())];
        let post = prefixes[rng.next_usize(prefixes.len())];
        let key = SENSITIVE_JSON_KEYS[rng.next_usize(SENSITIVE_JSON_KEYS.len())];

        let (sample, mobiles) = match round % 5 {
            0 => (format!("{pre} {secret} {post}"), None),
            1 => (format!("{pre} {key}={secret} {post}"), None),
            2 => (
                format!(r#"{{"{key}": "{secret}", "label": "{pre}"}}"#),
                None,
            ),
            3 => {
                let m1 = build_dynamic_mobile(&mut rng);
                let m2 = build_dynamic_mobile(&mut rng);
                (format!("{pre} {m1}, {m2} {secret} {post}"), Some((m1, m2)))
            }
            _ => (
                format!(
                    "{pre} {} {post}",
                    synthetic_cred_uri("svc", &probe, "api.example.com/v1")
                ),
                None,
            ),
        };

        let once = redact_text(&sample);
        let twice = redact_text(&once);
        let reference = redact_text_sequential_reference(&sample);

        assert_eq!(twice, once, "round {round}: non-idempotent");
        assert_eq!(once, reference, "round {round}: reference mismatch");
        assert!(!once.contains(&probe), "round {round}: secret leaked");
        assert!(
            might_contain_secret(&sample),
            "round {round}: prefilter missed secret"
        );
        if let Some((m1, m2)) = mobiles {
            assert!(!once.contains(&m1) && !once.contains(&m2));
        }
    }
}

#[test]
fn compile_extra_patterns_handles_valid_empty_and_invalid_with_index() {
    let Ok(empty) = compile_extra_patterns(&[]) else {
        panic!("empty pattern slice must compile");
    };
    assert!(empty.is_empty());

    let valid_raw = vec![r"custom_[0-9]{4}".to_string(), r"tenant-[a-z]+".to_string()];
    let Ok(valid) = compile_extra_patterns(&valid_raw) else {
        panic!("valid extra patterns must compile");
    };
    assert_eq!(valid.len(), 2);

    let bad_at_one = vec![r"ok_[a-z]+".to_string(), "[unclosed".to_string()];
    let Err(err_one) = compile_extra_patterns(&bad_at_one) else {
        panic!("invalid regex at index 1 must fail");
    };
    assert!(
        err_one
            .to_string()
            .contains("invalid extra redaction regex at index 1"),
        "unexpected error: {err_one:#}"
    );

    let bad_at_zero = vec!["(unclosed".to_string()];
    let Err(err_zero) = compile_extra_patterns(&bad_at_zero) else {
        panic!("invalid regex at index 0 must fail");
    };
    assert!(
        err_zero
            .to_string()
            .contains("invalid extra redaction regex at index 0"),
        "unexpected error: {err_zero:#}"
    );
}

#[test]
fn redact_text_with_extra_applies_builtin_and_custom_patterns() {
    let raw = vec![r"acct_[A-Z0-9]{8}".to_string(), r"pin#[0-9]{4}".to_string()];
    let Ok(extra) = compile_extra_patterns(&raw) else {
        panic!("extra patterns must compile");
    };

    let pat = synthetic_token(&["cardo", "_pat_", "ZzYyXxWwVvUuTtSsRrQqPpOo"]);
    let email = ["dev", "@", "example.com"].concat();
    let custom_a = ["acct_", "9988AABB"].concat();
    let custom_b = ["pin#", "4321"].concat();

    let dirty = format!("user={email} pat={pat} ref={custom_a} code={custom_b}");
    let out = redact_text_with_extra(&dirty, &extra);

    assert!(!out.contains(&email));
    assert!(!out.contains(&pat));
    assert!(!out.contains(&custom_a));
    assert!(!out.contains(&custom_b));
    assert!(out.contains("[REDACTED_CUSTOM]"));
    assert_eq!(redact_text_with_extra(&out, &extra), out);

    let clean = "INFO route=/v1/models status=200 latency_ms=12";
    assert_eq!(redact_text_with_extra(clean, &extra), clean);
}

#[test]
fn redact_json_value_with_extra_boundary_cases() {
    let raw = vec![r"x_custom_[0-9]{6}".to_string()];
    let Ok(extra) = compile_extra_patterns(&raw) else {
        panic!("extra pattern must compile");
    };

    let custom_hit = ["x_custom_", "123456"].concat();
    let api_key_raw = synthetic_token(&["raw_", "KeyValue123456789"]);
    let client_secret_raw = synthetic_token(&["raw_", "ClientSecret987654"]);
    let mut payload = serde_json::json!({
        "Api-Key": api_key_raw,
        "  CLIENT-SECRET  ": client_secret_raw,
        "password": 987654321u64,
        "secret": true,
        "token": { "nested": "raw" },
        "private_key": ["a", "b"],
        "refresh_token": serde_json::Value::Null,
        "access_token": "  env:FOO  ",
        "authorization": " file:/etc/x ",
        "items": [
            format!("trace {custom_hit} ok"),
            { "label": format!("inner {custom_hit}"), "count": 3 },
            "clean entry"
        ]
    });

    redact_json_value_with_extra(&mut payload, &extra);

    assert_eq!(payload["Api-Key"], "[REDACTED]");
    assert_eq!(payload["  CLIENT-SECRET  "], "[REDACTED]");
    assert_eq!(payload["password"], "[REDACTED]");
    assert_eq!(payload["secret"], "[REDACTED]");
    assert_eq!(payload["token"], "[REDACTED]");
    assert_eq!(payload["private_key"], "[REDACTED]");
    assert_eq!(payload["refresh_token"], serde_json::Value::Null);
    assert_eq!(payload["access_token"], "  env:FOO  ");
    assert_eq!(payload["authorization"], " file:/etc/x ");
    assert_eq!(payload["items"][0], "trace [REDACTED_CUSTOM] ok");
    assert_eq!(payload["items"][1]["label"], "inner [REDACTED_CUSTOM]");
    assert_eq!(payload["items"][1]["count"], 3);
    assert_eq!(payload["items"][2], "clean entry");
}

#[test]
fn redact_text_cow_returns_borrowed_for_clean_and_owned_for_secrets() {
    let clean_inputs = [
        "",
        "GET /api/status 200 ok latency_ms=5",
        "中文日志上下文 café 200 ok",
        "unix_ts=1700000000 status=ok",
    ];
    for input in clean_inputs {
        let out = redact_text_cow(input);
        assert!(
            matches!(out, std::borrow::Cow::Borrowed(_)),
            "expected Borrowed for clean input `{input}`"
        );
        assert_eq!(out.as_ref(), input);
    }

    let secret_inputs = [
        synthetic_token(&["cardo", "_pat_", "AbCdEfGhIjKlMnOpQrStUvWx"]),
        synthetic_token(&["s", "k", "-", "AaBbCcDdEeFfGgHhIiJjKkLlMmNn"]),
        ["alice", "@", "example.com"].concat(),
        ["139", "0011", "2233"].concat(),
    ];
    for input in &secret_inputs {
        let out = redact_text_cow(input);
        assert!(
            matches!(out, std::borrow::Cow::Owned(_)),
            "expected Owned for secret input"
        );
        assert_ne!(out.as_ref(), input.as_str());
    }
}
