use super::engine::{diff_json, json_item_key};
use super::{ConfigDiff, ConfigDiffChange, ConfigDiffEntry, diff_configs};
use crate::config::schema::CardoConfig;
use crate::crypto::sha256_hex;
use serde_json::json;

fn run_diff(
    prefix: &str,
    old: &serde_json::Value,
    new: &serde_json::Value,
) -> (
    Vec<ConfigDiffEntry>,
    Vec<ConfigDiffEntry>,
    Vec<ConfigDiffChange>,
) {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    diff_json(prefix, old, new, &mut added, &mut removed, &mut changed);
    (added, removed, changed)
}

#[test]
fn json_item_key_priority_and_empty_key_filtering() {
    assert_eq!(
        json_item_key(&json!({"id": "u1", "alias": "a1", "path": "/p1"})),
        Some("id=u1".to_string())
    );
    assert_eq!(
        json_item_key(&json!({"id": "", "alias": "a1", "path": "/p1"})),
        Some("alias=a1".to_string())
    );
    assert_eq!(
        json_item_key(&json!({"id": "", "alias": "", "path": "/p1"})),
        Some("path=/p1".to_string())
    );
    assert_eq!(
        json_item_key(&json!({"id": 42, "alias": "fast", "path": "/p1"})),
        Some("alias=fast".to_string())
    );
    assert_eq!(
        json_item_key(&json!({"id": "", "alias": "", "path": ""})),
        None
    );
    assert_eq!(json_item_key(&json!({"name": "no-key"})), None);
    assert_eq!(json_item_key(&json!("primitive")), None);
    assert_eq!(json_item_key(&json!([1, 2, 3])), None);
    assert_eq!(json_item_key(&json!(null)), None);
}

#[test]
fn keyed_array_diff_reordering_add_remove_change_and_empty_transitions() {
    let old = json!([{"id": "a", "v": 1}, {"id": "b", "v": 2}]);
    let new = json!([{"id": "b", "v": 20}, {"id": "c", "v": 3}]);
    let (added, removed, changed) = run_diff("items", &old, &new);

    assert_eq!(
        added,
        vec![ConfigDiffEntry {
            path: "items[id=c]".to_string(),
            value: json!({"id": "c", "v": 3}),
        }]
    );
    assert_eq!(
        removed,
        vec![ConfigDiffEntry {
            path: "items[id=a]".to_string(),
            value: json!({"id": "a", "v": 1}),
        }]
    );
    assert_eq!(
        changed,
        vec![ConfigDiffChange {
            path: "items[id=b].v".to_string(),
            before: json!(2),
            after: json!(20),
        }]
    );

    let reordered_old = json!([{"path": "/a", "v": 1}, {"path": "/b", "v": 2}]);
    let reordered_new = json!([{"path": "/b", "v": 2}, {"path": "/a", "v": 1}]);
    let (r_add, r_rem, r_chg) = run_diff("routes", &reordered_old, &reordered_new);
    assert!(r_add.is_empty());
    assert!(r_rem.is_empty());
    assert!(r_chg.is_empty());

    let (e_add, e_rem, e_chg) = run_diff("items", &json!([]), &json!([{"id": "first"}]));
    assert_eq!(e_add.len(), 1);
    assert_eq!(e_add[0].path, "items[id=first]");
    assert!(e_rem.is_empty());
    assert!(e_chg.is_empty());

    let (rem_add, rem_rem, rem_chg) = run_diff(
        "models",
        &json!([{"alias": "b"}, {"alias": "a"}]),
        &json!([]),
    );
    assert!(rem_add.is_empty());
    assert!(rem_chg.is_empty());
    assert_eq!(rem_rem.len(), 2);
    assert_eq!(rem_rem[0].path, "models[alias=a]");
    assert_eq!(rem_rem[1].path, "models[alias=b]");
}

#[test]
fn duplicate_and_unkeyed_arrays_fall_back_to_whole_array_change() {
    let dup = json!([{"id": "dup", "v": 1}, {"id": "dup", "v": 2}]);
    let empty = json!([]);
    let (a1, r1, c1) = run_diff("items", &dup, &empty);
    assert!(a1.is_empty() && r1.is_empty());
    assert_eq!(
        c1,
        vec![ConfigDiffChange {
            path: "items".to_string(),
            before: dup.clone(),
            after: empty.clone(),
        }]
    );

    let (a2, r2, c2) = run_diff("items", &empty, &dup);
    assert!(a2.is_empty() && r2.is_empty());
    assert_eq!(c2[0].path, "items");

    let (a3, r3, c3) = run_diff("tags", &json!(["a", "b"]), &json!(["a", "c"]));
    assert!(a3.is_empty() && r3.is_empty());
    assert_eq!(c3[0].path, "tags");
}

#[test]
fn type_mismatch_deep_nesting_and_depth_cap_are_deterministic() {
    let variants = [
        json!(null),
        json!(true),
        json!(42),
        json!("text"),
        json!([1, 2]),
        json!({"k": "v"}),
    ];
    for (i, before) in variants.iter().enumerate() {
        for (j, after) in variants.iter().enumerate() {
            if i == j {
                continue;
            }
            let (a, r, c) = run_diff("", before, after);
            assert!(a.is_empty() && r.is_empty());
            assert_eq!(c.len(), 1);
            assert_eq!(c[0].path, "");
        }
    }

    let old = json!({"ingress": {"routes": [{"path": "/api", "headers": {"x_test": "a"}}]}});
    let new = json!({"ingress": {"routes": [{"path": "/api", "headers": {"x_test": "b"}}]}});
    let (_, _, c) = run_diff("", &old, &new);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].path, "ingress.routes[path=/api].headers.x_test");

    let mut deep_old = json!(1);
    let mut deep_new = json!(2);
    for _ in 0..48 {
        deep_old = json!({"n": deep_old});
        deep_new = json!({"n": deep_new});
    }
    let (_, _, deep_changes) = run_diff("", &deep_old, &deep_new);
    assert_eq!(deep_changes.len(), 1);
}

#[test]
fn diff_configs_hashes_redacts_secrets_and_validation_messages() {
    let base = CardoConfig::default();
    let same_diff = diff_configs(&base, &base);
    assert_eq!(same_diff.old_sha256, same_diff.new_sha256);
    assert_eq!(same_diff.old_sha256.len(), 64);
    assert!(same_diff.added.is_empty());
    assert!(same_diff.removed.is_empty());
    assert!(same_diff.changed.is_empty());
    assert!(same_diff.valid);

    let email = ["ops", "example.com"].join("@");
    let raw_token = "raw-token-value-9876";
    let mut updated = base.clone();
    updated.portal.title = format!("Portal {} {raw_token} {email}", "Bearer");

    let diff_first = diff_configs(&base, &updated);
    let diff_second = diff_configs(&base, &updated);
    assert_eq!(diff_first, diff_second);
    assert_ne!(diff_first.old_sha256, diff_first.new_sha256);

    let expected_old_hash = sha256_hex(
        &serde_json::to_vec(&serde_json::to_value(&base).expect("serialize old config"))
            .expect("encode old config"),
    );
    assert_eq!(diff_first.old_sha256, expected_old_hash);
    assert_eq!(diff_first.changed.len(), 1);
    let after_str = diff_first.changed[0].after.as_str().unwrap();
    assert!(after_str.contains("Bearer [REDACTED]"));
    assert!(after_str.contains("[REDACTED_EMAIL]"));
    assert!(!after_str.contains(raw_token));
    assert!(!after_str.contains(&email));

    let mut invalid = base.clone();
    invalid.outbound.external_proxy_url =
        Some(["http://", "u", ":", "supersecretpass", "@example.com:8080"].concat());
    let invalid_diff = diff_configs(&base, &invalid);
    assert!(!invalid_diff.valid);
    assert!(!invalid_diff.errors.is_empty());
    for err in &invalid_diff.errors {
        assert!(!err.contains("supersecretpass"));
    }

    let encoded = serde_json::to_string(&same_diff).unwrap();
    let decoded: ConfigDiff = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, same_diff);
}
