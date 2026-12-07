//! Redacted structural JSON diff for declarative Cardo configuration previews.

use super::schema::CardoConfig;
use crate::crypto::sha256_hex;
use crate::redact::redact_json_value;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigDiffEntry {
    pub path: String,
    pub value: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigDiffChange {
    pub path: String,
    pub before: serde_json::Value,
    pub after: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigDiff {
    pub added: Vec<ConfigDiffEntry>,
    pub removed: Vec<ConfigDiffEntry>,
    pub changed: Vec<ConfigDiffChange>,
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub old_sha256: String,
    pub new_sha256: String,
}

fn json_item_key(val: &serde_json::Value) -> Option<String> {
    let obj = val.as_object()?;
    for field in ["id", "alias", "path"] {
        if let Some(s) = obj.get(field).and_then(serde_json::Value::as_str)
            && !s.is_empty()
        {
            return Some(format!("{field}={s}"));
        }
    }
    None
}

fn diff_json(
    prefix: &str,
    old: &serde_json::Value,
    new: &serde_json::Value,
    added: &mut Vec<ConfigDiffEntry>,
    removed: &mut Vec<ConfigDiffEntry>,
    changed: &mut Vec<ConfigDiffChange>,
) {
    if old == new {
        return;
    }

    match (old, new) {
        (serde_json::Value::Object(o_map), serde_json::Value::Object(n_map)) => {
            let mut keys: BTreeSet<&String> = BTreeSet::new();
            keys.extend(o_map.keys());
            keys.extend(n_map.keys());

            for k in keys {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                match (o_map.get(k), n_map.get(k)) {
                    (None, Some(nv)) => added.push(ConfigDiffEntry {
                        path,
                        value: nv.clone(),
                    }),
                    (Some(ov), None) => removed.push(ConfigDiffEntry {
                        path,
                        value: ov.clone(),
                    }),
                    (Some(ov), Some(nv)) => diff_json(&path, ov, nv, added, removed, changed),
                    (None, None) => {}
                }
            }
        }
        (serde_json::Value::Array(o_arr), serde_json::Value::Array(n_arr)) => {
            let all_keyed = (!o_arr.is_empty() || !n_arr.is_empty())
                && o_arr.iter().all(|v| json_item_key(v).is_some())
                && n_arr.iter().all(|v| json_item_key(v).is_some());

            if all_keyed {
                let mut o_by_key = BTreeMap::new();
                for v in o_arr {
                    if let Some(k) = json_item_key(v) {
                        o_by_key.insert(k, v);
                    }
                }
                let mut n_by_key = BTreeMap::new();
                for v in n_arr {
                    if let Some(k) = json_item_key(v) {
                        n_by_key.insert(k, v);
                    }
                }
                if o_by_key.len() != o_arr.len() || n_by_key.len() != n_arr.len() {
                    changed.push(ConfigDiffChange {
                        path: prefix.to_string(),
                        before: old.clone(),
                        after: new.clone(),
                    });
                    return;
                }
                let mut keys: BTreeSet<&String> = BTreeSet::new();
                keys.extend(o_by_key.keys());
                keys.extend(n_by_key.keys());

                for k in keys {
                    let path = format!("{prefix}[{k}]");
                    match (o_by_key.get(k), n_by_key.get(k)) {
                        (None, Some(nv)) => added.push(ConfigDiffEntry {
                            path,
                            value: (*nv).clone(),
                        }),
                        (Some(ov), None) => removed.push(ConfigDiffEntry {
                            path,
                            value: (*ov).clone(),
                        }),
                        (Some(ov), Some(nv)) => diff_json(&path, ov, nv, added, removed, changed),
                        (None, None) => {}
                    }
                }
            } else {
                changed.push(ConfigDiffChange {
                    path: prefix.to_string(),
                    before: old.clone(),
                    after: new.clone(),
                });
            }
        }
        _ => {
            changed.push(ConfigDiffChange {
                path: prefix.to_string(),
                before: old.clone(),
                after: new.clone(),
            });
        }
    }
}

/// Computes a deterministic, redacted structural diff between two `CardoConfig`
/// snapshots together with validation results for `new`.
pub fn diff_configs(old: &CardoConfig, new: &CardoConfig) -> ConfigDiff {
    let mut old_val = serde_json::to_value(old).unwrap_or(serde_json::Value::Null);
    let mut new_val = serde_json::to_value(new).unwrap_or(serde_json::Value::Null);

    let old_sha256 = serde_json::to_vec(&old_val)
        .map(|b| sha256_hex(&b))
        .unwrap_or_default();
    let new_sha256 = serde_json::to_vec(&new_val)
        .map(|b| sha256_hex(&b))
        .unwrap_or_default();

    // Belt-and-suspenders redaction in case an unvalidated `new` contains raw tokens.
    redact_json_value(&mut old_val);
    redact_json_value(&mut new_val);

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    diff_json(
        "",
        &old_val,
        &new_val,
        &mut added,
        &mut removed,
        &mut changed,
    );

    let report = new.validate_report();
    ConfigDiff {
        added,
        removed,
        changed,
        valid: report.valid,
        errors: report.errors,
        warnings: report.warnings,
        old_sha256,
        new_sha256,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn keyed_array_diff_formats_paths_and_handles_add_remove_change() {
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

        let (m_added, m_removed, m_changed) = run_diff(
            "models",
            &json!([{"alias": "fast", "rpm": 60}]),
            &json!([{"alias": "fast", "rpm": 120}, {"alias": "smart", "rpm": 30}]),
        );
        assert_eq!(m_added.len(), 1);
        assert_eq!(m_added[0].path, "models[alias=smart]");
        assert!(m_removed.is_empty());
        assert_eq!(m_changed.len(), 1);
        assert_eq!(m_changed[0].path, "models[alias=fast].rpm");

        let (r_added, r_removed, r_changed) = run_diff(
            "routes",
            &json!([{"path": "/api", "enabled": true}]),
            &json!([{"path": "/health", "enabled": true}]),
        );
        assert_eq!(r_added.len(), 1);
        assert_eq!(r_added[0].path, "routes[path=/health]");
        assert_eq!(r_removed.len(), 1);
        assert_eq!(r_removed[0].path, "routes[path=/api]");
        assert!(r_changed.is_empty());

        let (e_added, e_removed, e_changed) =
            run_diff("items", &json!([]), &json!([{"id": "first"}]));
        assert_eq!(e_added.len(), 1);
        assert_eq!(e_added[0].path, "items[id=first]");
        assert!(e_removed.is_empty());
        assert!(e_changed.is_empty());
    }

    #[test]
    fn duplicate_keys_in_old_or_new_array_fall_back_to_whole_array_change() {
        let old_dup = json!([{"id": "dup", "v": 1}, {"id": "dup", "v": 2}]);
        let new_unique = json!([{"id": "dup", "v": 1}]);
        let (added, removed, changed) = run_diff("items", &old_dup, &new_unique);
        assert!(added.is_empty());
        assert!(removed.is_empty());
        assert_eq!(
            changed,
            vec![ConfigDiffChange {
                path: "items".to_string(),
                before: old_dup,
                after: new_unique,
            }]
        );

        let old_unique = json!([{"alias": "main", "v": 1}]);
        let new_dup = json!([{"alias": "main", "v": 1}, {"alias": "main", "v": 2}]);
        let (added2, removed2, changed2) = run_diff("models", &old_unique, &new_dup);
        assert!(added2.is_empty());
        assert!(removed2.is_empty());
        assert_eq!(
            changed2,
            vec![ConfigDiffChange {
                path: "models".to_string(),
                before: old_unique,
                after: new_dup,
            }]
        );
    }

    #[test]
    fn unkeyed_arrays_fall_back_to_whole_array_change() {
        let old_prim = json!(["a", "b"]);
        let new_prim = json!(["a", "c"]);
        let (added, removed, changed) = run_diff("tags", &old_prim, &new_prim);
        assert!(added.is_empty());
        assert!(removed.is_empty());
        assert_eq!(
            changed,
            vec![ConfigDiffChange {
                path: "tags".to_string(),
                before: old_prim,
                after: new_prim,
            }]
        );

        let old_mixed = json!([{"id": "ok"}, {"name": "missing-key"}]);
        let new_mixed = json!([{"id": "ok"}, {"id": ""}]);
        let (m_added, m_removed, m_changed) = run_diff("entries", &old_mixed, &new_mixed);
        assert!(m_added.is_empty());
        assert!(m_removed.is_empty());
        assert_eq!(
            m_changed,
            vec![ConfigDiffChange {
                path: "entries".to_string(),
                before: old_mixed,
                after: new_mixed,
            }]
        );
    }

    #[test]
    fn nested_object_diff_formats_paths_and_ignores_equal_values() {
        let same = json!({"outer": {"inner": {"k": 1}, "list": [1, 2]}});
        let (s_added, s_removed, s_changed) = run_diff("", &same, &same);
        assert!(s_added.is_empty());
        assert!(s_removed.is_empty());
        assert!(s_changed.is_empty());

        let old = json!({
            "outer": {
                "keep": true,
                "remove_me": "gone",
                "change_me": 1,
                "shape": {"nested": true}
            },
            "top_removed": "old"
        });
        let new = json!({
            "outer": {
                "keep": true,
                "add_me": "fresh",
                "change_me": 2,
                "shape": "scalar"
            },
            "top_added": "new"
        });
        let (added, removed, changed) = run_diff("", &old, &new);

        assert_eq!(
            added,
            vec![
                ConfigDiffEntry {
                    path: "outer.add_me".to_string(),
                    value: json!("fresh"),
                },
                ConfigDiffEntry {
                    path: "top_added".to_string(),
                    value: json!("new"),
                },
            ]
        );
        assert_eq!(
            removed,
            vec![
                ConfigDiffEntry {
                    path: "outer.remove_me".to_string(),
                    value: json!("gone"),
                },
                ConfigDiffEntry {
                    path: "top_removed".to_string(),
                    value: json!("old"),
                },
            ]
        );
        assert_eq!(
            changed,
            vec![
                ConfigDiffChange {
                    path: "outer.change_me".to_string(),
                    before: json!(1),
                    after: json!(2),
                },
                ConfigDiffChange {
                    path: "outer.shape".to_string(),
                    before: json!({"nested": true}),
                    after: json!("scalar"),
                },
            ]
        );
    }

    #[test]
    fn diff_configs_computes_hashes_redacts_secrets_and_is_deterministic() {
        let base = CardoConfig::default();
        let same_diff = diff_configs(&base, &base);
        assert_eq!(same_diff.old_sha256, same_diff.new_sha256);
        assert_eq!(same_diff.old_sha256.len(), 64);
        assert!(same_diff.old_sha256.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(same_diff.added.is_empty());
        assert!(same_diff.removed.is_empty());
        assert!(same_diff.changed.is_empty());
        assert!(same_diff.valid);
        assert!(same_diff.errors.is_empty());

        let email = ["ops", "cardo.example"].join("@");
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
        let expected_new_hash = sha256_hex(
            &serde_json::to_vec(&serde_json::to_value(&updated).expect("serialize new config"))
                .expect("encode new config"),
        );
        assert_eq!(diff_first.old_sha256, expected_old_hash);
        assert_eq!(diff_first.new_sha256, expected_new_hash);

        assert_eq!(diff_first.changed.len(), 1);
        assert_eq!(diff_first.changed[0].path, "portal.title");
        let after_str = diff_first.changed[0]
            .after
            .as_str()
            .expect("redacted portal.title string");
        assert!(after_str.contains("Bearer [REDACTED]"));
        assert!(after_str.contains("[REDACTED_EMAIL]"));
        assert!(!after_str.contains(raw_token));
        assert!(!after_str.contains(&email));

        let mut rotated = updated.clone();
        rotated.portal.title = format!("Portal {} raw-token-value-1111 {email}", "Bearer");
        let rotated_diff = diff_configs(&updated, &rotated);
        assert_ne!(rotated_diff.old_sha256, rotated_diff.new_sha256);
        assert!(rotated_diff.added.is_empty());
        assert!(rotated_diff.removed.is_empty());
        assert!(rotated_diff.changed.is_empty());

        let mut invalid = base.clone();
        invalid.mesh.steal_warn_pct = -1.0;
        let invalid_diff = diff_configs(&base, &invalid);
        assert!(!invalid_diff.valid);
        assert!(!invalid_diff.errors.is_empty());
    }
}
