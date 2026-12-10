mod engine;
#[cfg(test)]
mod tests;

use super::schema::CardoConfig;
use crate::crypto::sha256_hex;
use crate::redact::{redact_json_value, redact_text};
use engine::diff_json;
use serde::{Deserialize, Serialize};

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

pub fn diff_configs(old: &CardoConfig, new: &CardoConfig) -> ConfigDiff {
    let mut old_val = serde_json::to_value(old).unwrap_or(serde_json::Value::Null);
    let mut new_val = serde_json::to_value(new).unwrap_or(serde_json::Value::Null);

    let old_sha256 = serde_json::to_vec(&old_val)
        .map(|b| sha256_hex(&b))
        .unwrap_or_default();
    let new_sha256 = serde_json::to_vec(&new_val)
        .map(|b| sha256_hex(&b))
        .unwrap_or_default();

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
        errors: report.errors.into_iter().map(|e| redact_text(&e)).collect(),
        warnings: report
            .warnings
            .into_iter()
            .map(|w| redact_text(&w))
            .collect(),
        old_sha256,
        new_sha256,
    }
}
