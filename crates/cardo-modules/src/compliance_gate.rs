use crate::control_mcp::{CONTROL_MCP_TOOL_COUNT, control_mcp_manifest_sha256};
use cardo_core::redact::{redact_text_cow, scrub_text};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::sync::LazyLock;

pub const COMPLIANCE_POLICY_VERSION: &str = "2026-04-v1";
pub const MAX_COMPLIANCE_PAYLOAD_BYTES: usize = 256 * 1024;
pub const MAX_COMPLIANCE_FIELD_BYTES: usize = 64 * 1024;
pub const MAX_COMPLIANCE_JSON_DEPTH: usize = 16;
pub const MAX_COMPLIANCE_JSON_NODES: usize = 4096;
pub const BANNED_MODEL_TOKENS: &[&str] = &["carbon"];

const MODEL_KEY_NAMES: &[&str] = &[
    "model",
    "model_id",
    "upstream_model",
    "alias",
    "default_model",
    "fallback_model",
];

static IPV4_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^0-9.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:$|[^0-9.])")
        .expect("valid static ipv4 regex") // INVARIANT: static literal regex
});

static HOST_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:(?:/(?:home|Users|root|media|srv|var/lib)/[A-Za-z0-9._-]+)|(?:[A-Za-z]:\\Users\\[A-Za-z0-9._-]+))",
    )
    .expect("valid static host path regex") // INVARIANT: static literal regex
});

static HUMAN_TIME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:\d+\s*(?:work\s*)?(?:days?|weeks?|months?|quarters?|sprints?|man[- ]?(?:hours?|days?|weeks?|months?)|person[- ]?(?:hours?|days?|weeks?|months?))|(?:eta|deadline|timeline)\s*[:=]\s*\d+\s*(?:hours?|days?|weeks?|months?))\b",
    )
    .expect("valid static human time regex") // INVARIANT: static literal regex
});

static YAML_MODEL_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?im)^\s*(?:model|model_id|upstream_model|alias|default_model|fallback_model)\s*:\s*(.+)$",
    )
    .expect("valid static yaml model regex") // INVARIANT: static literal regex
});

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceCategory {
    BannedModel,
    SecretOrPiiLeak,
    PrivateNetworkLeak,
    HostPathLeak,
    HumanTimeConstraint,
    PayloadBounds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ComplianceViolation {
    pub code: String,
    pub category: ComplianceCategory,
    pub field: String,
    pub detail: String,
}

impl ComplianceViolation {
    fn new(code: &str, category: ComplianceCategory, field: &str, detail: &str) -> Self {
        Self {
            code: code.to_string(),
            category,
            field: field.to_string(),
            detail: scrub_text(detail),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ComplianceCheckRequest {
    #[serde(default)]
    pub model_id: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub config_yaml: Option<String>,
    #[serde(default)]
    pub payload: Option<Value>,
    #[serde(default = "default_true")]
    pub public_boundary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ComplianceVerdict {
    pub allowed: bool,
    pub policy_version: String,
    pub checked_bytes: usize,
    pub control_mcp_manifest_sha256: String,
    #[serde(default)]
    pub violations: Vec<ComplianceViolation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CompliancePolicySummary {
    pub policy_version: String,
    pub banned_model_tokens: Vec<String>,
    pub max_payload_bytes: usize,
    pub max_json_depth: usize,
    pub max_json_nodes: usize,
    pub control_mcp_manifest_sha256: String,
    pub control_mcp_tool_count: usize,
}

pub fn is_banned_model_id(model_id: &str) -> bool {
    let lower = model_id.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    BANNED_MODEL_TOKENS
        .iter()
        .any(|token| lower.contains(token))
}

pub fn compliance_policy_summary() -> CompliancePolicySummary {
    CompliancePolicySummary {
        policy_version: COMPLIANCE_POLICY_VERSION.to_string(),
        banned_model_tokens: BANNED_MODEL_TOKENS
            .iter()
            .map(|t| (*t).to_string())
            .collect(),
        max_payload_bytes: MAX_COMPLIANCE_PAYLOAD_BYTES,
        max_json_depth: MAX_COMPLIANCE_JSON_DEPTH,
        max_json_nodes: MAX_COMPLIANCE_JSON_NODES,
        control_mcp_manifest_sha256: control_mcp_manifest_sha256(),
        control_mcp_tool_count: CONTROL_MCP_TOOL_COUNT,
    }
}

fn is_disallowed_public_ipv4(a: u8, b: u8, c: u8, d: u8) -> bool {
    if (a == 127)
        || (a == 0 && b == 0 && c == 0 && d == 0)
        || (a == 100 && b == 64)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
    {
        return false;
    }
    let is_rfc1918 = a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168);
    let is_link_local = a == 169 && b == 254;
    let is_tailnet_cgnat = a == 100 && (65..=127).contains(&b);
    is_rfc1918 || is_link_local || is_tailnet_cgnat
}

fn contains_private_ipv4(input: &str) -> bool {
    for caps in IPV4_RE.captures_iter(input) {
        let parsed = (
            caps.get(1).and_then(|m| m.as_str().parse::<u8>().ok()),
            caps.get(2).and_then(|m| m.as_str().parse::<u8>().ok()),
            caps.get(3).and_then(|m| m.as_str().parse::<u8>().ok()),
            caps.get(4).and_then(|m| m.as_str().parse::<u8>().ok()),
        );
        if let (Some(a), Some(b), Some(c), Some(d)) = parsed
            && is_disallowed_public_ipv4(a, b, c, d)
        {
            return true;
        }
    }
    false
}

fn scan_text_field(
    field: &str,
    value: &str,
    public_boundary: bool,
    violations: &mut Vec<ComplianceViolation>,
) {
    if value.as_bytes().contains(&0) {
        violations.push(ComplianceViolation::new(
            "nul_byte_forbidden",
            ComplianceCategory::PayloadBounds,
            field,
            "input contains forbidden NUL byte",
        ));
    }
    if value.len() > MAX_COMPLIANCE_FIELD_BYTES {
        violations.push(ComplianceViolation::new(
            "field_size_exceeded",
            ComplianceCategory::PayloadBounds,
            field,
            &format!(
                "field exceeds maximum allowed size ({} > {} bytes)",
                value.len(),
                MAX_COMPLIANCE_FIELD_BYTES
            ),
        ));
        return;
    }
    if matches!(redact_text_cow(value), Cow::Owned(_)) {
        violations.push(ComplianceViolation::new(
            "secret_or_pii_detected",
            ComplianceCategory::SecretOrPiiLeak,
            field,
            "sensitive credential, token, or PII pattern detected and redacted",
        ));
    }
    if public_boundary && contains_private_ipv4(value) {
        violations.push(ComplianceViolation::new(
            "private_ip_leak",
            ComplianceCategory::PrivateNetworkLeak,
            field,
            "non-loopback private or tailnet IPv4 address is forbidden on public boundary",
        ));
    }
    if public_boundary && HOST_PATH_RE.is_match(value) {
        violations.push(ComplianceViolation::new(
            "host_path_leak",
            ComplianceCategory::HostPathLeak,
            field,
            "host-specific filesystem path is forbidden on public boundary",
        ));
    }
    if HUMAN_TIME_RE.is_match(value) {
        violations.push(ComplianceViolation::new(
            "human_time_constraint_forbidden",
            ComplianceCategory::HumanTimeConstraint,
            field,
            "human calendar or effort-time constraint is forbidden in deterministic policy specs",
        ));
    }
}

fn is_model_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    MODEL_KEY_NAMES.contains(&lower.as_str())
}

fn scan_json_value(
    value: &Value,
    path: &str,
    depth: usize,
    node_count: &mut usize,
    public_boundary: bool,
    violations: &mut Vec<ComplianceViolation>,
) {
    *node_count = node_count.saturating_add(1);
    if *node_count > MAX_COMPLIANCE_JSON_NODES {
        if !violations
            .iter()
            .any(|v| v.code == "json_node_cap_exceeded")
        {
            violations.push(ComplianceViolation::new(
                "json_node_cap_exceeded",
                ComplianceCategory::PayloadBounds,
                path,
                &format!("JSON payload exceeds maximum node count ({MAX_COMPLIANCE_JSON_NODES})"),
            ));
        }
        return;
    }
    if depth > MAX_COMPLIANCE_JSON_DEPTH {
        if !violations.iter().any(|v| v.code == "json_depth_exceeded") {
            violations.push(ComplianceViolation::new(
                "json_depth_exceeded",
                ComplianceCategory::PayloadBounds,
                path,
                &format!(
                    "JSON payload exceeds maximum nesting depth ({MAX_COMPLIANCE_JSON_DEPTH})"
                ),
            ));
        }
        return;
    }

    match value {
        Value::String(s) => scan_text_field(path, s, public_boundary, violations),
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let child = format!("{path}[{idx}]");
                scan_json_value(
                    item,
                    &child,
                    depth + 1,
                    node_count,
                    public_boundary,
                    violations,
                );
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let child = format!("{path}.{k}");
                if is_model_key(k)
                    && let Some(model_str) = v.as_str()
                    && is_banned_model_id(model_str)
                {
                    violations.push(ComplianceViolation::new(
                        "banned_model_id",
                        ComplianceCategory::BannedModel,
                        &child,
                        "model identifier matches fail-closed blocklist",
                    ));
                }
                scan_json_value(
                    v,
                    &child,
                    depth + 1,
                    node_count,
                    public_boundary,
                    violations,
                );
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

pub fn evaluate_compliance(req: &ComplianceCheckRequest) -> ComplianceVerdict {
    let mut violations = Vec::new();
    let mut checked_bytes = 0usize;

    if let Some(ref model_id) = req.model_id {
        checked_bytes = checked_bytes.saturating_add(model_id.len());
        if is_banned_model_id(model_id) {
            violations.push(ComplianceViolation::new(
                "banned_model_id",
                ComplianceCategory::BannedModel,
                "model_id",
                "model identifier matches fail-closed blocklist",
            ));
        }
        scan_text_field("model_id", model_id, req.public_boundary, &mut violations);
    }

    if let Some(ref text) = req.text {
        checked_bytes = checked_bytes.saturating_add(text.len());
        scan_text_field("text", text, req.public_boundary, &mut violations);
    }

    if let Some(ref yaml) = req.config_yaml {
        checked_bytes = checked_bytes.saturating_add(yaml.len());
        for caps in YAML_MODEL_LINE_RE.captures_iter(yaml) {
            if let Some(m) = caps.get(1) {
                let candidate = m.as_str().trim().trim_matches(|c| c == '"' || c == '\'');
                if is_banned_model_id(candidate) {
                    violations.push(ComplianceViolation::new(
                        "banned_model_id",
                        ComplianceCategory::BannedModel,
                        "config_yaml",
                        "YAML configuration references a banned model identifier",
                    ));
                    break;
                }
            }
        }
        scan_text_field("config_yaml", yaml, req.public_boundary, &mut violations);
    }

    if let Some(ref payload) = req.payload {
        let encoded_len = serde_json::to_vec(payload).map(|v| v.len()).unwrap_or(0);
        checked_bytes = checked_bytes.saturating_add(encoded_len);
        if encoded_len > MAX_COMPLIANCE_PAYLOAD_BYTES {
            violations.push(ComplianceViolation::new(
                "payload_size_exceeded",
                ComplianceCategory::PayloadBounds,
                "payload",
                &format!(
                    "payload exceeds maximum allowed size ({encoded_len} > {MAX_COMPLIANCE_PAYLOAD_BYTES} bytes)"
                ),
            ));
        } else {
            let mut node_count = 0usize;
            scan_json_value(
                payload,
                "payload",
                0,
                &mut node_count,
                req.public_boundary,
                &mut violations,
            );
        }
    }

    if checked_bytes > MAX_COMPLIANCE_PAYLOAD_BYTES
        && !violations.iter().any(|v| v.code == "payload_size_exceeded")
    {
        violations.push(ComplianceViolation::new(
            "payload_size_exceeded",
            ComplianceCategory::PayloadBounds,
            "request",
            &format!(
                "total checked payload exceeds maximum allowed size ({checked_bytes} > {MAX_COMPLIANCE_PAYLOAD_BYTES} bytes)"
            ),
        ));
    }

    ComplianceVerdict {
        allowed: violations.is_empty(),
        policy_version: COMPLIANCE_POLICY_VERSION.to_string(),
        checked_bytes,
        control_mcp_manifest_sha256: control_mcp_manifest_sha256(),
        violations,
    }
}

pub fn evaluate_compliance_raw_json(raw: &[u8]) -> Result<ComplianceVerdict, ComplianceViolation> {
    if raw.len() > MAX_COMPLIANCE_PAYLOAD_BYTES {
        return Err(ComplianceViolation::new(
            "payload_size_exceeded",
            ComplianceCategory::PayloadBounds,
            "body",
            &format!(
                "raw request body exceeds maximum allowed size ({} > {MAX_COMPLIANCE_PAYLOAD_BYTES} bytes)",
                raw.len()
            ),
        ));
    }
    let req: ComplianceCheckRequest = serde_json::from_slice(raw).map_err(|_| {
        ComplianceViolation::new(
            "invalid_schema",
            ComplianceCategory::PayloadBounds,
            "body",
            "request body must be a valid ComplianceCheckRequest JSON object",
        )
    })?;
    Ok(evaluate_compliance(&req))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn clean_public_request_passes_and_emits_stable_manifest_hash() {
        let test_subnet = format!("{}.{}.{}.{}", 100, 64, 0, 10);
        let req = ComplianceCheckRequest {
            model_id: Some("gemini-4-neon".to_string()),
            text: Some(format!(
                "loopback 127.0.0.1 and test subnet {test_subnet} are allowed"
            )),
            config_yaml: Some("upstream_model: gemini-4-neon\n".to_string()),
            payload: Some(json!({ "model_id": "gemini-4-neon", "host": "example.com" })),
            public_boundary: true,
        };
        let v1 = evaluate_compliance(&req);
        let v2 = evaluate_compliance(&req);
        assert!(v1.allowed, "unexpected violations: {:?}", v1.violations);
        assert!(v1.violations.is_empty());
        assert_eq!(v1.control_mcp_manifest_sha256.len(), 64);
        assert_eq!(
            v1.control_mcp_manifest_sha256,
            v2.control_mcp_manifest_sha256
        );
    }

    #[test]
    fn banned_model_id_rejected_case_insensitively_across_fields() {
        for banned in ["carbon", "Gemini-4-Carbon", "CARBON-PRO", "my_carbon_alias"] {
            assert!(is_banned_model_id(banned));
            let v = evaluate_compliance(&ComplianceCheckRequest {
                model_id: Some(banned.to_string()),
                ..Default::default()
            });
            assert!(!v.allowed);
            assert!(
                v.violations
                    .iter()
                    .any(|x| x.category == ComplianceCategory::BannedModel)
            );
        }

        let yaml_verdict = evaluate_compliance(&ComplianceCheckRequest {
            config_yaml: Some("upstream_model: \"gemini-4-CaRbOn\"\n".to_string()),
            ..Default::default()
        });
        assert!(!yaml_verdict.allowed);
        assert!(
            yaml_verdict
                .violations
                .iter()
                .any(|x| x.category == ComplianceCategory::BannedModel)
        );

        let json_verdict = evaluate_compliance(&ComplianceCheckRequest {
            payload: Some(json!({ "nested": { "upstream_model": "Carbon-Latest" } })),
            ..Default::default()
        });
        assert!(!json_verdict.allowed);
        assert!(
            json_verdict
                .violations
                .iter()
                .any(|x| x.category == ComplianceCategory::BannedModel)
        );
    }

    #[test]
    fn synthetic_secret_and_pii_leaks_are_rejected_without_echoing_raw_secret() {
        let fake_api_key = ["sk", "-", "syntheticTestKey9876543210abcdef"].concat();
        let fake_email = ["operator", "@", "example", ".com"].concat();
        let combined = format!("token={fake_api_key} contact={fake_email}");

        let verdict = evaluate_compliance(&ComplianceCheckRequest {
            text: Some(combined),
            public_boundary: true,
            ..Default::default()
        });
        assert!(!verdict.allowed);
        assert!(
            verdict
                .violations
                .iter()
                .any(|x| x.category == ComplianceCategory::SecretOrPiiLeak)
        );
        let serialized = serde_json::to_string(&verdict).unwrap();
        assert!(!serialized.contains(&fake_api_key));
        assert!(!serialized.contains(&fake_email));
    }

    #[test]
    fn private_ips_host_paths_and_human_time_constraints_fail_closed() {
        let private_ip = format!("{}.{}.{}.{}", 10, 0, 0, 42);
        let private_tailnet = format!("{}.{}.{}.{}", 100, 88, 1, 2);
        let host_path = format!("/{}/{}/repo", "home", "alice");
        let req = ComplianceCheckRequest {
            text: Some(format!(
                "connect {private_ip} {private_tailnet} at {host_path} with timeline: 2 weeks"
            )),
            public_boundary: true,
            ..Default::default()
        };
        let verdict = evaluate_compliance(&req);
        assert!(!verdict.allowed);
        assert!(
            verdict
                .violations
                .iter()
                .any(|x| x.category == ComplianceCategory::PrivateNetworkLeak)
        );
        assert!(
            verdict
                .violations
                .iter()
                .any(|x| x.category == ComplianceCategory::HostPathLeak)
        );
        assert!(
            verdict
                .violations
                .iter()
                .any(|x| x.category == ComplianceCategory::HumanTimeConstraint)
        );
    }

    #[test]
    fn oversized_and_deeply_nested_payloads_rejected_fail_closed() {
        let oversized = vec![b'a'; MAX_COMPLIANCE_PAYLOAD_BYTES + 1];
        let err = evaluate_compliance_raw_json(&oversized).unwrap_err();
        assert_eq!(err.category, ComplianceCategory::PayloadBounds);
        assert_eq!(err.code, "payload_size_exceeded");

        let mut deep = json!("leaf");
        for _ in 0..=MAX_COMPLIANCE_JSON_DEPTH + 2 {
            deep = json!({ "next": deep });
        }
        let verdict = evaluate_compliance(&ComplianceCheckRequest {
            payload: Some(deep),
            public_boundary: true,
            ..Default::default()
        });
        assert!(!verdict.allowed);
        assert!(
            verdict
                .violations
                .iter()
                .any(|x| x.code == "json_depth_exceeded")
        );
    }
}
