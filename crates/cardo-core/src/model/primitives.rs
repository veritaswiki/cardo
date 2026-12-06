//! Core classification enums, three primitives (`Endpoint`, `Policy`, `StreamEvent`),
//! and standard API envelope DTOs.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

// ---------------------------------------------------------------------------
// Core Classification Enums
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Ok,
    #[default]
    Unknown,
    Warn,
    Critical,
}

impl Severity {
    /// Numeric severity rank strictly ordered `Ok(0) < Unknown(1) < Warn(2) < Critical(3)`.
    pub const fn rank(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Unknown => 1,
            Self::Warn => 2,
            Self::Critical => 3,
        }
    }

    pub const fn max_severity(a: Self, b: Self) -> Self {
        if b.rank() > a.rank() { b } else { a }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Unknown => "unknown",
            Self::Warn => "warn",
            Self::Critical => "critical",
        }
    }

    /// Infers log line severity uniformly across local file tailers, journald, and edge probes.
    pub fn infer_from_log_line(line: &str) -> Self {
        let upper = line.to_ascii_uppercase();
        if upper.contains("ERROR")
            || upper.contains("FATAL")
            || upper.contains("CRIT")
            || upper.contains("PANIC")
        {
            Self::Critical
        } else if upper.contains("WARN") {
            Self::Warn
        } else {
            Self::Ok
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ok" => Ok(Self::Ok),
            "unknown" => Ok(Self::Unknown),
            "warn" => Ok(Self::Warn),
            "critical" => Ok(Self::Critical),
            other => anyhow::bail!("unknown severity '{other}'"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plane {
    /// Data / traffic forwarding plane (lock-free, never blocked by Yin).
    #[default]
    Yang,
    /// Control / ops / observability plane (SQLite, probes, logs, updater).
    Yin,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointKind {
    CloudflareIngress,
    TailscaleServe,
    #[default]
    LocalService,
    RemoteNode,
    PortalSite,
    McpUpstream,
    ModelUpstream,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    #[default]
    Http,
    Https,
    Sse,
    StreamableHttp,
    Tcp,
    UnixSocket,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Healthy,
    Degraded,
    Unhealthy,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    SystemdLog,
    FileLog,
    ProbeLog,
    #[default]
    GatewayPulse,
    AuditEvent,
}

impl StreamKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemdLog => "systemd_log",
            Self::FileLog => "file_log",
            Self::ProbeLog => "probe_log",
            Self::GatewayPulse => "gateway_pulse",
            Self::AuditEvent => "audit_event",
        }
    }
}

impl fmt::Display for StreamKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for StreamKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "systemd_log" => Ok(Self::SystemdLog),
            "file_log" => Ok(Self::FileLog),
            "probe_log" => Ok(Self::ProbeLog),
            "gateway_pulse" => Ok(Self::GatewayPulse),
            "audit_event" => Ok(Self::AuditEvent),
            other => anyhow::bail!("unknown stream kind '{other}'"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    #[default]
    None,
    AuthDenied,
    PolicyBlocked,
    BadHeader,
    UpstreamTimeout,
    UpstreamError,
    RateLimited,
    BudgetExceeded,
    Truncated,
    ConfigInvalid,
    Internal,
}

impl ErrorClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AuthDenied => "auth_denied",
            Self::PolicyBlocked => "policy_blocked",
            Self::BadHeader => "bad_header",
            Self::UpstreamTimeout => "upstream_timeout",
            Self::UpstreamError => "upstream_error",
            Self::RateLimited => "rate_limited",
            Self::BudgetExceeded => "budget_exceeded",
            Self::Truncated => "truncated",
            Self::ConfigInvalid => "config_invalid",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for ErrorClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ErrorClass {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "auth_denied" => Ok(Self::AuthDenied),
            "policy_blocked" => Ok(Self::PolicyBlocked),
            "bad_header" => Ok(Self::BadHeader),
            "upstream_timeout" => Ok(Self::UpstreamTimeout),
            "upstream_error" => Ok(Self::UpstreamError),
            "rate_limited" => Ok(Self::RateLimited),
            "budget_exceeded" => Ok(Self::BudgetExceeded),
            "truncated" => Ok(Self::Truncated),
            "config_invalid" => Ok(Self::ConfigInvalid),
            "internal" => Ok(Self::Internal),
            other => anyhow::bail!("unknown error class '{other}'"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureKind {
    CloudflarePublic,
    TailscaleFunnel,
    TailnetOnly,
    #[default]
    Loopback,
    Lan,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeSource {
    #[default]
    Local,
    Probe,
    Tailscale,
    Inventory,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortalAccessBadge {
    #[default]
    LocalLoopback,
    TailnetDirect,
    CloudflarePublic,
    Offline,
}

// ---------------------------------------------------------------------------
// Three Core Primitives: Endpoint, Policy, StreamEvent
// ---------------------------------------------------------------------------

/// Primitive 1: Uniform coordinate for any ingress, service, node, portal site,
/// MCP upstream, or model upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Endpoint {
    pub id: String,
    pub kind: EndpointKind,
    pub plane: Plane,
    pub address: String,
    pub transport: TransportKind,
    pub tls: bool,
    pub auth_ref: Option<String>,
    pub health: HealthStatus,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// Primitive 2: Declarative, diffable, machine-enforced contract for MCP tool
/// pruning, header sanitization, output bounds, model routing, and redaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Policy {
    pub id: String,
    pub scope: String,
    #[serde(default)]
    pub allow_tools: Vec<String>,
    #[serde(default)]
    pub deny_tools: Vec<String>,
    #[serde(default)]
    pub strip_headers: Vec<String>,
    #[serde(default)]
    pub inject_headers: BTreeMap<String, String>,
    pub max_response_bytes: Option<usize>,
    pub rate_limit_rpm: Option<u32>,
    #[serde(default)]
    pub model_aliases: BTreeMap<String, String>,
    #[serde(default)]
    pub redact_rules: Vec<String>,
    #[serde(default)]
    pub read_only: bool,
}

/// Primitive 3: Unified redacted stream event spanning local logs, remote probe
/// logs, Yang gateway pulses, and audit records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct StreamEvent {
    pub ts: DateTime<Utc>,
    pub req_id: String,
    pub source: String,
    pub endpoint_id: Option<String>,
    pub kind: StreamKind,
    pub severity: Severity,
    pub status: Option<u16>,
    pub err_class: ErrorClass,
    pub ttft_ms: Option<u64>,
    pub total_ms: Option<u64>,
    pub bytes: Option<u64>,
    pub redacted_summary: String,
}

// ---------------------------------------------------------------------------
// API Envelope
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ApiError {
    pub code: String,
    pub err_class: ErrorClass,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ApiEnvelope<T> {
    pub ok: bool,
    pub ts: DateTime<Utc>,
    pub data: Option<T>,
    pub error: Option<ApiError>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl<T> ApiEnvelope<T> {
    pub fn ok(data: T) -> Self {
        Self {
            ok: true,
            ts: Utc::now(),
            data: Some(data),
            error: None,
            warnings: Vec::new(),
        }
    }

    pub fn err(code: impl Into<String>, err_class: ErrorClass, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            ts: Utc::now(),
            data: None,
            error: Some(ApiError {
                code: code.into(),
                err_class,
                message: message.into(),
            }),
            warnings: Vec::new(),
        }
    }
}
