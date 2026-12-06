use super::prefilter::is_sensitive_key_suffix3;
use super::*;

#[test]
fn preserves_unix_timestamps_while_redacting_phones_and_emails() {
    let email = ["alice", "example.com"].join("@");
    let mobile = ["138", "1234", "5678"].concat();
    let intl = ["+1", "415", "555", "0199"].join("-");
    let raw = format!("ts=1733221100 ms=1733221100123 email={email} tel={mobile} intl={intl}");
    let clean = redact_text(&raw);

    assert!(clean.contains("ts=1733221100"));
    assert!(clean.contains("ms=1733221100123"));
    assert!(!clean.contains(&email));
    assert!(!clean.contains(&mobile));
    assert!(!clean.contains("555-0199"));
    assert!(clean.contains("[REDACTED_EMAIL]"));
    assert!(clean.contains("[REDACTED_PHONE]"));
}

#[test]
fn redacts_json_values_and_preserves_secret_refs() {
    let mut val = serde_json::json!({
        "api_key": "raw_value_should_hide",
        "token": "env:CARDO_ADMIN_TOKEN",
        "note": format!("contact {}", ["ops", "cardo.example"].join("@"))
    });
    redact_json_value(&mut val);
    assert_eq!(val["api_key"], "[REDACTED]");
    assert_eq!(val["token"], "env:CARDO_ADMIN_TOKEN");
    assert_eq!(val["note"], "contact [REDACTED_EMAIL]");
}

#[test]
fn every_sensitive_json_key_is_redacted_in_json_and_unquoted_and_quoted_text() {
    let secret = "supersecretvalue123";
    for key in SENSITIVE_JSON_KEYS {
        // 1. JSON value redaction
        let mut val = serde_json::json!({ (*key): secret });
        redact_json_value(&mut val);
        assert_eq!(
            val[*key], "[REDACTED]",
            "redact_json_value missed SENSITIVE_JSON_KEYS entry '{key}'"
        );

        // 2. Unquoted key=value text redaction
        let unquoted = format!("ctx {key}={secret} ok=1");
        let clean_unquoted = redact_text(&unquoted);
        assert!(
            !clean_unquoted.contains(secret),
            "redact_text leaked unquoted '{key}={secret}' -> '{clean_unquoted}'"
        );
        assert!(
            clean_unquoted.contains("[REDACTED]") && clean_unquoted.contains("ok=1"),
            "unexpected redaction output for '{key}': '{clean_unquoted}'"
        );

        // 3. Hyphenated unquoted variant (e.g. hmac-secret=...)
        let hyphen_key = key.replace('_', "-");
        let hyphen_text = format!("ctx {hyphen_key}={secret}&ok=1");
        let clean_hyphen = redact_text(&hyphen_text);
        assert!(
            !clean_hyphen.contains(secret),
            "redact_text leaked hyphenated '{hyphen_key}={secret}' -> '{clean_hyphen}'"
        );

        // 4. Quoted JSON/YAML text redaction
        let quoted = format!(r#"{{"{key}": "{secret}"}}"#);
        let clean_quoted = redact_text(&quoted);
        assert!(
            !clean_quoted.contains(secret),
            "redact_text leaked quoted '{key}' -> '{clean_quoted}'"
        );
    }
}

fn sequential_reference_redact(input: &str) -> String {
    let mut out = input.to_string();
    for (re, repl) in &REDACTOR.patterns {
        out = re.replace_all(&out, *repl).into_owned();
    }
    out
}

#[test]
fn fast_prefilter_and_regexset_match_full_sequential_pass_bit_for_bit() {
    // 1. Invariant: EVERY sensitive key & header suffix MUST be covered by is_sensitive_key_suffix3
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

    // 2. Verify clean benchmark lines short-circuit on the fast ASCII prefilter
    let clean_samples = [
        "",
        "POST /mcp/nmem-readonly tool=memory_search -> 200 ttft_ms=3 total_ms=9 bytes=1420 req=a1b2c3d4e5f6",
        "POST /mcp/nmem-readonly tool=memory_get -> 200 ttft_ms=2 total_ms=6 bytes=812 req=0f9e8d7c6b5a",
        "POST /v1/chat/completions alias=cardo/fast-lite -> upstream-fast-v1 (200) ttft_ms=14 total_ms=48 bytes=3120",
        "GET /api/network node=hub-main reachable=true active_streams=0 dropped_events=0 status=200",
        "ts=1733221100 ms=1733221100123 hash=1381234567890abcd",
        "INFO 中文状态正常 node=edge-01 latency=4ms",
    ];
    for s in clean_samples {
        assert_eq!(
            redact_text(s),
            sequential_reference_redact(s),
            "clean mismatch on: {s}"
        );
        assert!(
            matches!(redact_text_cow(s), Cow::Borrowed(_)),
            "clean line should borrow without allocating: {s}"
        );
    }

    // 3. Comprehensive equivalence corpus covering ALL 11 secret classes & tricky edge cases
    let jwt = [
        "eyJhbGciOiJSUzI1NiJ9",
        "eyJzdWIiOiJ1c2VyXzEyMyJ9",
        "signaturePartXYZ12345",
    ]
    .join(".");
    let pem = [
        "-----BEGIN ",
        "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnFakeTestPayload012345\n-----END ",
        "RSA PRIVATE KEY-----",
    ]
    .concat();
    let mobile = ["139", "8765", "4321"].concat();
    let intl = ["+44", "20", "7946", "0958"].join(" ");
    let email = ["ops.team+alerts", "cardo.example"].join("@");
    let sk_dash = ["sk", "-", "syntheticKeyValue012345"].concat();
    let sk_under = ["sk", "_", "syntheticKeyValue012345"].concat();
    let ghp = ["ghp", "_", "1234567890abcdefghij1234"].concat();
    let gho = ["gho", "_", "1234567890abcdefghij5678"].concat();
    let ghpat = ["github_pat", "_", "1234567890abcdefghij5678"].concat();
    let xox = ["xoxp", "-", "1234567890-abcdefghij"].concat();
    let aiza = ["AIza", "SyB1234567890abcdefghijklmno"].concat();
    let cf = ["cf", "_", "abcdef1234567890"].concat();
    let ops_tok = ["ops", "-", "abcdef1234567890"].concat();
    let tskey = ["tskey", "-", "auth-k1234567890abcdef"].concat();
    let cardo_tok = ["cardo", "_", "abcdef1234567890"].concat();
    let cardo_pat = ["cardo_pat_", "AbCdEf0123456789-_XYZ9876543210-"].concat();
    let cardo_sid = ["cardo_sid_", "ZyXwVu9876543210_-abcDEF0123456_"].concat();

    let mut cases: Vec<String> = vec![
        pem.clone(),
        format!("{pem}{mobile}"),
        jwt.clone(),
        "Authorization: Bearer synthetic_bearer_tok_001".to_string(),
        "authorization: bearer synthetic_lower_tok_002".to_string(),
        "BASIC dXNlcjpwYXNzMTIz".to_string(),
        "Proxy-Authorization: Basic dXNlcjpwYXNz".to_string(),
        "Cookie: sid=abc123; theme=dark".to_string(),
        "Set-Cookie: session=xyz987; HttpOnly".to_string(),
        "X-Api-Key: header_secret_value_001".to_string(),
        "Authorization: \"unclosed_quote".to_string(),
        format!(
            "https://{}:{}@{}",
            "svc_user", "my_super_pass", "cardo.example:8443/path"
        ),
        "GET /cb?auth=inline_auth_val&token=inline_tok_val&ok=1".to_string(),
        r#"{"API-KEY" : "upper_quoted_secret", "client_secret": "cs_val"}"#.to_string(),
        "'passphrase' = 'my-pass-phrase'".to_string(),
        format!(
            "tokens: {sk_dash} {sk_under} {ghp} {gho} {ghpat} {xox} {aiza} {cf} {ops_tok} {tskey} {cardo_tok} {cardo_pat} {cardo_sid}"
        ),
        format!("contact {email} or call {intl} / ({mobile})"),
        format!("mixed: Bearer tok_012345 jwt={jwt} email={email} key={sk_dash} tel={mobile}"),
        "not-a-secret: cardo/fast-lite sk-short xox-short eyJshort".to_string(),
        "unicode whitespace before colon: token\u{00A0}=\u{00A0}secret123".to_string(),
        "token\x0b=supersecret123".to_string(),
        "Authorization\x0b: raw_cred".to_string(),
    ];
    for key in SENSITIVE_JSON_KEYS {
        let hyphen = key.replace('_', "-");
        let upper = key.to_ascii_uppercase();
        cases.push(format!("{key}=val123456 ok"));
        cases.push(format!("{hyphen}: val123456 ok"));
        cases.push(format!(r#""{upper}" : "val123456""#));
    }

    for case in &cases {
        let fast = redact_text(case);
        let reference = sequential_reference_redact(case);
        assert_eq!(
            fast, reference,
            "bit-for-bit redaction divergence for input: {case}"
        );
    }
}

#[test]
fn redacts_cardo_pat_and_cardo_sid_tokens_completely_without_leakage() {
    let pat = crate::crypto::generate_prefixed_token("cardo_pat");
    let sid = crate::crypto::generate_prefixed_token("cardo_sid");
    let pat_edge = ["cardo_pat_", "0123456789abcde-"].concat();
    let sid_edge = ["cardo_sid_", "fedcba987654321_"].concat();

    let raw = format!("auth pat={pat} sid={sid} edge1={pat_edge} edge2={sid_edge} trailing_ok=1");
    let clean = redact_text(&raw);
    for secret in [&pat, &sid, &pat_edge, &sid_edge] {
        let suffix = secret.split_once('_').map(|(_, r)| r).unwrap_or(secret);
        assert!(
            !clean.contains(secret.as_str()),
            "leaked full token in: {clean}"
        );
        assert!(!clean.contains(suffix), "leaked token suffix in: {clean}");
    }
    assert!(clean.contains("pat=[REDACTED_TOKEN]"));
    assert!(clean.contains("sid=[REDACTED_TOKEN]"));
    assert!(clean.contains("edge1=[REDACTED_TOKEN]"));
    assert!(clean.contains("edge2=[REDACTED_TOKEN]"));
    assert!(clean.contains("trailing_ok=1"));

    let mut json = serde_json::json!({
        "note": format!("minted {pat} for session {sid}"),
        "safe": "workspace-personal"
    });
    redact_json_value(&mut json);
    assert_eq!(
        json["note"],
        "minted [REDACTED_TOKEN] for session [REDACTED_TOKEN]"
    );
    assert_eq!(json["safe"], "workspace-personal");
}

#[test]
fn scrub_text_deterministic_utf8_and_secret_fuzz_invariants() {
    let mut state: u64 = 0x5EED_CAFE_1234_5678;
    let mut next_u64 = || -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let utf8_fragments = [
        "中文日志",
        "边界🚀测试",
        "αβγδε",
        "line\nbreak",
        "   ",
        "=",
        ":",
        "/",
        "?",
        "&",
        "\"",
        "'",
    ];

    for round in 0..128u64 {
        let suffix = format!("{:016x}{:08x}", next_u64(), round);
        let secrets = [
            format!("{}{}", ["sk", "-"].concat(), suffix),
            format!("{}{}", ["tskey", "-auth-"].concat(), suffix),
            format!("{}{}", ["cardo", "_pat_"].concat(), suffix),
            format!("{}{}", ["ghp", "_"].concat(), suffix),
            format!("{}{}", ["AIza", "Sy"].concat(), suffix),
        ];
        let secret = &secrets[(next_u64() as usize) % secrets.len()];
        let pre = utf8_fragments[(next_u64() as usize) % utf8_fragments.len()];
        let mid = utf8_fragments[(next_u64() as usize) % utf8_fragments.len()];
        let post = utf8_fragments[(next_u64() as usize) % utf8_fragments.len()];

        let sample = match round % 3 {
            0 => format!("{pre} token={secret} {mid} Authorization: Bearer {secret} {post}"),
            1 => format!("{pre} https://user:{secret}@api.example.com/v1?k={secret} {post}"),
            _ => format!("{pre} {mid} {secret} {post}"),
        };

        let once = redact_text(&sample);
        assert!(
            !once.contains(&suffix),
            "round {round}: secret suffix leaked in scrubbed output: {once}"
        );
        assert_eq!(
            redact_text(&once),
            once,
            "round {round}: scrub_text must be idempotent"
        );
    }
}
