use super::{ConfigDiffChange, ConfigDiffEntry};
use std::collections::{BTreeMap, BTreeSet};

const MAX_DIFF_DEPTH: usize = 32;

pub(super) fn json_item_key(val: &serde_json::Value) -> Option<String> {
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

fn join_path(prefix: &str, segment: &str) -> String {
    if prefix.is_empty() {
        segment.to_owned()
    } else {
        format!("{prefix}.{segment}")
    }
}

fn index_keyed_array(arr: &[serde_json::Value]) -> Option<BTreeMap<String, &serde_json::Value>> {
    let mut indexed = BTreeMap::new();
    for item in arr {
        let key = json_item_key(item)?;
        if indexed.insert(key, item).is_some() {
            return None;
        }
    }
    Some(indexed)
}

fn diff_keyed_array(
    prefix: &str,
    old_arr: &[serde_json::Value],
    new_arr: &[serde_json::Value],
    added: &mut Vec<ConfigDiffEntry>,
    removed: &mut Vec<ConfigDiffEntry>,
    changed: &mut Vec<ConfigDiffChange>,
    depth: usize,
) {
    let (Some(old_map), Some(new_map)) = (index_keyed_array(old_arr), index_keyed_array(new_arr))
    else {
        changed.push(ConfigDiffChange {
            path: prefix.to_owned(),
            before: serde_json::Value::Array(old_arr.to_vec()),
            after: serde_json::Value::Array(new_arr.to_vec()),
        });
        return;
    };

    let keys: BTreeSet<&str> = old_map
        .keys()
        .chain(new_map.keys())
        .map(String::as_str)
        .collect();

    for key in keys {
        let item_path = format!("{prefix}[{key}]");
        match (old_map.get(key), new_map.get(key)) {
            (None, Some(nv)) => added.push(ConfigDiffEntry {
                path: item_path,
                value: (*nv).clone(),
            }),
            (Some(ov), None) => removed.push(ConfigDiffEntry {
                path: item_path,
                value: (*ov).clone(),
            }),
            (Some(ov), Some(nv)) => {
                diff_json_depth(&item_path, ov, nv, added, removed, changed, depth + 1)
            }
            (None, None) => {}
        }
    }
}

fn diff_json_depth(
    prefix: &str,
    old: &serde_json::Value,
    new: &serde_json::Value,
    added: &mut Vec<ConfigDiffEntry>,
    removed: &mut Vec<ConfigDiffEntry>,
    changed: &mut Vec<ConfigDiffChange>,
    depth: usize,
) {
    if old == new {
        return;
    }

    if depth >= MAX_DIFF_DEPTH {
        changed.push(ConfigDiffChange {
            path: prefix.to_owned(),
            before: old.clone(),
            after: new.clone(),
        });
        return;
    }

    match (old, new) {
        (serde_json::Value::Object(old_map), serde_json::Value::Object(new_map)) => {
            let keys: BTreeSet<&str> = old_map
                .keys()
                .chain(new_map.keys())
                .map(String::as_str)
                .collect();

            for key in keys {
                let path = join_path(prefix, key);
                match (old_map.get(key), new_map.get(key)) {
                    (None, Some(nv)) => added.push(ConfigDiffEntry {
                        path,
                        value: nv.clone(),
                    }),
                    (Some(ov), None) => removed.push(ConfigDiffEntry {
                        path,
                        value: ov.clone(),
                    }),
                    (Some(ov), Some(nv)) => {
                        diff_json_depth(&path, ov, nv, added, removed, changed, depth + 1)
                    }
                    (None, None) => {}
                }
            }
        }
        (serde_json::Value::Array(old_arr), serde_json::Value::Array(new_arr)) => {
            diff_keyed_array(prefix, old_arr, new_arr, added, removed, changed, depth);
        }
        _ => {
            changed.push(ConfigDiffChange {
                path: prefix.to_owned(),
                before: old.clone(),
                after: new.clone(),
            });
        }
    }
}

pub(super) fn diff_json(
    prefix: &str,
    old: &serde_json::Value,
    new: &serde_json::Value,
    added: &mut Vec<ConfigDiffEntry>,
    removed: &mut Vec<ConfigDiffEntry>,
    changed: &mut Vec<ConfigDiffChange>,
) {
    diff_json_depth(prefix, old, new, added, removed, changed, 0);
}
