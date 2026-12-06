//! Secret reference parser and `0600`-enforced resolver (`env:` / `file:` with `#json:` and `#env:`).

use crate::crypto::verify_mode_0600;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// A reference to a credential stored outside configuration files.
///
/// Currently accepts `env:<VAR_NAME>` and `file:<PATH>` (`0600` enforced, optionally
/// suffixed with `#json:<key>` or `#env:<KEY>`). Legacy `ws_secret:` vault references
/// and raw plaintext secrets are strictly rejected fail-closed.
/// Extension seam reserved for Wave 5C `PR-5.6` external SecretProvider URIs
/// (`clavis://`, `op://`, `bw://`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretRef(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretFileExtractor<'a> {
    RawTrimmed,
    JsonKey(&'a str),
    EnvKey(&'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretRefKind<'a> {
    Env(&'a str),
    File {
        path: &'a str,
        extractor: SecretFileExtractor<'a>,
    },
}

impl SecretRef {
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn parse_kind(&self) -> Result<SecretRefKind<'_>> {
        let raw = self.0.trim();
        if let Some(var) = raw.strip_prefix("env:") {
            let valid = !var.is_empty()
                && var
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if !valid {
                bail!("invalid env secret reference (expected 'env:VAR_NAME')");
            }
            return Ok(SecretRefKind::Env(var));
        }

        if let Some(rest) = raw.strip_prefix("file:") {
            if rest.is_empty() || rest.contains('\0') || rest.trim().is_empty() {
                bail!("invalid file secret reference (expected 'file:/path/to/secret')");
            }
            let (path, extractor) = match rest.split_once('#') {
                None => (rest, SecretFileExtractor::RawTrimmed),
                Some((p, frag)) => {
                    if let Some(key) = frag.strip_prefix("json:") {
                        if key.is_empty() {
                            bail!("empty #json: selector in file secret reference");
                        }
                        (p, SecretFileExtractor::JsonKey(key))
                    } else if let Some(key) = frag.strip_prefix("env:") {
                        if key.is_empty() {
                            bail!("empty #env: selector in file secret reference");
                        }
                        (p, SecretFileExtractor::EnvKey(key))
                    } else {
                        bail!(
                            "unsupported file secret selector '#{frag}' (use #json:<key> or #env:<KEY>)"
                        );
                    }
                }
            };
            if path.trim().is_empty() {
                bail!("empty path in file secret reference");
            }
            return Ok(SecretRefKind::File { path, extractor });
        }

        bail!(
            "secret reference must start with 'env:' or 'file:' (plaintext secrets are forbidden in config)"
        )
    }

    pub fn validate(&self, field_path: &str) -> Result<()> {
        self.parse_kind()
            .with_context(|| format!("invalid secret reference at '{field_path}'"))?;
        Ok(())
    }

    /// Resolves this `env:` or `file:` reference without ever leaking raw file paths,
    /// file contents, or secret values in error messages.
    pub fn resolve(&self, enforce_0600: bool) -> Result<String> {
        match self.parse_kind()? {
            SecretRefKind::Env(var) => {
                let val = std::env::var(var)
                    .map_err(|_| anyhow::anyhow!("environment secret reference is unset"))?;
                let trimmed = val.trim().to_string();
                if trimmed.is_empty() {
                    bail!("environment secret reference is empty");
                }
                Ok(trimmed)
            }
            SecretRefKind::File { path, extractor } => {
                let file_path = Path::new(path);
                let _meta = std::fs::metadata(file_path)
                    .map_err(|_| anyhow::anyhow!("secret file reference is unavailable"))?;
                if enforce_0600 && verify_mode_0600(file_path).is_err() {
                    bail!("secret file reference failed strict 0600 permission policy");
                }
                let content = std::fs::read_to_string(file_path)
                    .map_err(|_| anyhow::anyhow!("failed reading secret file reference"))?;
                let extracted = extract_secret_from_content(&content, extractor)?;
                if extracted.is_empty() {
                    bail!("resolved secret value is empty");
                }
                Ok(extracted)
            }
        }
    }
}

fn extract_secret_from_content(
    content: &str,
    extractor: SecretFileExtractor<'_>,
) -> Result<String> {
    match extractor {
        SecretFileExtractor::RawTrimmed => Ok(content.trim().to_string()),
        SecretFileExtractor::JsonKey(key) => {
            let parsed: serde_json::Value = serde_json::from_str(content)
                .map_err(|_| anyhow::anyhow!("secret file is not valid JSON"))?;
            let target = parsed.get(key).or_else(|| {
                let mut cur = &parsed;
                for segment in key.split('.') {
                    cur = cur.get(segment)?;
                }
                Some(cur)
            });
            let val = target
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("requested JSON secret key is missing or empty"))?;
            Ok(val.to_string())
        }
        SecretFileExtractor::EnvKey(key) => {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let stripped = trimmed
                    .strip_prefix("export ")
                    .map(str::trim_start)
                    .unwrap_or(trimmed);
                let Some((k, raw_val)) = stripped.split_once('=') else {
                    continue;
                };
                if k.trim() != key {
                    continue;
                }
                let v = strip_matching_quotes(raw_val.trim()).trim();
                if !v.is_empty() {
                    return Ok(v.to_string());
                }
            }
            bail!("requested env key in secret file is missing or empty")
        }
    }
}

fn strip_matching_quotes(val: &str) -> &str {
    if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        inner
    } else if let Some(inner) = val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        inner
    } else {
        val
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_legacy_ws_secret_reference_and_plaintext() {
        assert!(
            SecretRef::new("ws_secret:team-alpha/api_key")
                .parse_kind()
                .is_err()
        );
        assert!(
            SecretRef::new("plaintext_token_not_allowed")
                .parse_kind()
                .is_err()
        );
        assert!(matches!(
            SecretRef::new("env:CARDO_TEST_TOKEN").parse_kind(),
            Ok(SecretRefKind::Env("CARDO_TEST_TOKEN"))
        ));
    }
}
