use cardo_core::redact::{SENSITIVE_JSON_KEYS, redact_json_value, redact_text, redact_text_cow};
use serde_json::{Map, Value};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_ascii(&mut self, len: usize) -> String {
        const ALPH: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let idx = (self.next() as usize) % ALPH.len();
            out.push(ALPH[idx] as char);
        }
        out
    }
}

#[test]
fn property_redact_zero_leakage_and_zero_panic_over_1200_payloads() {
    let mut rng = SplitMix64(0xCAFE_BABE_2026_1206);
    let unicode_noise = [
        "🚀",
        "太空站",
        "e\u{0301}",
        "\u{200d}",
        "\0",
        "\n",
        "\t",
        "：",
    ];

    for case_idx in 0..1_200usize {
        let tok_body = rng.gen_ascii(24);
        let jwt = format!(
            "eyJhbGciOiJIUzI1NiJ9.eyJ{}.{}",
            rng.gen_ascii(18),
            rng.gen_ascii(22)
        );
        let bearer = format!("Bearer tok_{}", tok_body);
        let sk_token = format!("sk-proj-{}", rng.gen_ascii(28));
        let gh_token = format!("ghp_{}", rng.gen_ascii(36));
        let noise = unicode_noise[case_idx % unicode_noise.len()];

        // 1. Free-form text (headers, URLs, malformed/UTF-8 mix)
        let raw_text = format!(
            "Authorization: {bearer}\nX-Noise: {noise}\nurl=https://example.invalid/cb?access_token={sk_token}&gh={gh_token}&jwt={jwt}"
        );
        let redacted = redact_text(&raw_text);
        assert!(
            !redacted.contains(&tok_body),
            "case {case_idx}: bearer token body leaked"
        );
        assert!(
            !redacted.contains(&sk_token),
            "case {case_idx}: sk-proj token leaked"
        );
        assert!(
            !redacted.contains(&gh_token),
            "case {case_idx}: ghp_ token leaked"
        );
        assert!(!redacted.contains(&jwt), "case {case_idx}: jwt leaked");

        // 2. Benign text fast-path must borrow without allocating
        let benign = format!("normal log line #{case_idx} {noise} status=ok");
        assert!(matches!(
            redact_text_cow(&benign),
            std::borrow::Cow::Borrowed(_)
        ));

        // 3. Nested JSON with arbitrary sensitive keys
        let key = SENSITIVE_JSON_KEYS[case_idx % SENSITIVE_JSON_KEYS.len()];
        let secret_val = format!("secret_val_{}", rng.gen_ascii(20));
        let mut inner = Map::new();
        inner.insert(key.to_string(), Value::String(secret_val.clone()));
        inner.insert("nested_msg".to_string(), Value::String(raw_text));
        let mut outer = Value::Object(Map::from_iter([
            ("depth".to_string(), Value::from(case_idx as u64)),
            (
                "payload".to_string(),
                Value::Array(vec![Value::Object(inner)]),
            ),
        ]));
        redact_json_value(&mut outer);
        let serialized = outer.to_string();
        assert!(
            !serialized.contains(&secret_val),
            "case {case_idx}: sensitive JSON key `{key}` leaked"
        );
        assert!(!serialized.contains(&tok_body));
        assert!(!serialized.contains(&sk_token));
        assert!(!serialized.contains(&gh_token));
        assert!(!serialized.contains(&jwt));
    }
}
