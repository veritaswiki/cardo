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
