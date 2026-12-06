//! Declarative configuration schema, typed auth/upstream enums, defaults,
//! and projection into canonical `Endpoint` and `Policy` core primitives.

mod identity;
mod routing;

pub use identity::*;
pub use routing::*;

use crate::model::{Endpoint, EndpointKind, HealthStatus, Plane, Policy, TransportKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct CardoConfig {
    pub version: u32,
    pub server: ServerConfig,
    pub outbound: OutboundConfig,
    pub identity: IdentityConfig,
    pub vault: VaultConfig,
    pub ingress: IngressConfig,
    pub mesh: MeshConfig,
    pub ai_pipe: AiPipeConfig,
    pub portal: PortalConfig,
    pub ledger: LedgerConfig,
    pub control_mcp: ControlMcpConfig,
    pub update: UpdateConfig,
}

impl Default for CardoConfig {
    fn default() -> Self {
        Self {
            version: 1,
            server: ServerConfig::default(),
            outbound: OutboundConfig::default(),
            identity: IdentityConfig::default(),
            vault: VaultConfig::default(),
            ingress: IngressConfig::default(),
            mesh: MeshConfig::default(),
            ai_pipe: AiPipeConfig::default(),
            portal: PortalConfig::default(),
            ledger: LedgerConfig::default(),
            control_mcp: ControlMcpConfig::default(),
            update: UpdateConfig::default(),
        }
    }
}

/// Deterministic 3-lane outbound routing classification for zero-conflict
/// coexistence with mobile/desktop VPN & proxy clients (e.g. Bettbox/Mihomo/Surge).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundLane {
    /// Lane 1: Loopback (`127.0.0.1`, `::1`, `localhost`) and RFC1918/ULA LAN direct.
    LoopbackOrLan,
    /// Lane 2: Tailscale CGNAT (`100.64.0.0/10`), Tailscale IPv6 (`fd7a:115c:a1e0::/48`),
    /// and configured Tailnet domains (e.g. `.ts.net`).
    Tailnet,
    /// Lane 3: Public internet / external AI upstreams / GitHub Release checks.
    External,
}

impl OutboundLane {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LoopbackOrLan => "loopback_or_lan",
            Self::Tailnet => "tailnet",
            Self::External => "external",
        }
    }
}

/// Declarative 3-lane outbound proxy routing configuration.
///
/// Enables Android Plan-2 coexistence (zero `VpnService`): Cardo binds only to
/// `127.0.0.1` and splits outbound requests deterministically across:
/// - Lane 1 (`LoopbackOrLan`): always direct (`no_proxy`), zero loop risk;
/// - Lane 2 (`Tailnet`): optional loopback SOCKS5/HTTP userspace `tsnet` bridge;
/// - Lane 3 (`External`): optional loopback proxy (e.g. Bettbox/Mihomo `127.0.0.1:7890`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct OutboundConfig {
    /// Optional loopback proxy URL (`socks5h://`, `socks5://`, `http://`, `https://`)
    /// for Lane 3 (`External`) traffic. Restricted to loopback hosts (fail-closed).
    pub external_proxy_url: Option<String>,
    /// Optional loopback proxy URL for Lane 2 (`Tailnet`) traffic (e.g. userspace `tsnet`).
    /// Restricted to loopback hosts (fail-closed).
    pub tailnet_socks_url: Option<String>,
    /// Domain suffixes routed via Lane 2 (`Tailnet`). Defaults to `[".ts.net"]`.
    pub tailnet_domains: Vec<String>,
    /// Domain suffixes always routed via Lane 1 (`LoopbackOrLan`) direct.
    pub bypass_domains: Vec<String>,
}

impl Default for OutboundConfig {
    fn default() -> Self {
        Self {
            external_proxy_url: None,
            tailnet_socks_url: None,
            tailnet_domains: vec![".ts.net".to_string()],
            bypass_domains: vec![".local".to_string(), ".internal".to_string()],
        }
    }
}

fn domain_matches_suffix(host_lower: &str, suffix: &str) -> bool {
    let clean = suffix.trim().to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }
    if let Some(bare) = clean.strip_prefix('.') {
        !bare.is_empty() && (host_lower == bare || host_lower.ends_with(&clean))
    } else {
        host_lower == clean
            || host_lower
                .strip_suffix(&clean)
                .is_some_and(|prefix| prefix.ends_with('.'))
    }
}

/// Classifies an outbound target URL into one of Cardo's 3 deterministic lanes:
/// `LoopbackOrLan`, `Tailnet`, or `External`.
pub fn classify_outbound_lane(target_url: &str, cfg: &OutboundConfig) -> OutboundLane {
    let Ok(parsed) = url::Url::parse(target_url.trim()) else {
        return OutboundLane::External;
    };
    let Some(raw_host) = parsed.host_str() else {
        return OutboundLane::External;
    };
    let clean = raw_host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host.trim());
    let host_lower = clean.to_ascii_lowercase();

    if let Ok(ip) = host_lower.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                let octets = v4.octets();
                if v4.is_loopback() || v4.is_private() || v4.is_link_local() {
                    OutboundLane::LoopbackOrLan
                } else if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 {
                    OutboundLane::Tailnet
                } else {
                    OutboundLane::External
                }
            }
            std::net::IpAddr::V6(v6) => {
                let seg = v6.segments();
                if v6.is_loopback() || (seg[0] & 0xffc0) == 0xfe80 {
                    OutboundLane::LoopbackOrLan
                } else if seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0 {
                    OutboundLane::Tailnet
                } else if (seg[0] & 0xfe00) == 0xfc00 {
                    OutboundLane::LoopbackOrLan
                } else {
                    OutboundLane::External
                }
            }
        };
    }

    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || cfg
            .bypass_domains
            .iter()
            .any(|s| domain_matches_suffix(&host_lower, s))
    {
        return OutboundLane::LoopbackOrLan;
    }

    if cfg
        .tailnet_domains
        .iter()
        .any(|s| domain_matches_suffix(&host_lower, s))
    {
        return OutboundLane::Tailnet;
    }

    OutboundLane::External
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct ServerConfig {
    pub bind_host: String,
    pub port: u16,
    pub data_dir: PathBuf,
    pub max_request_body_bytes: usize,
    pub drain_timeout_secs: u64,
    pub pulse_channel_capacity: usize,
    #[serde(default = "default_max_inflight_streams")]
    pub max_inflight_streams: usize,
}

fn default_max_inflight_streams() -> usize {
    1024
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_host: "127.0.0.1".to_string(),
            port: 18080,
            data_dir: PathBuf::from("./data"),
            max_request_body_bytes: 4 * 1024 * 1024,
            drain_timeout_secs: 15,
            pulse_channel_capacity: 4096,
            max_inflight_streams: default_max_inflight_streams(),
        }
    }
}

impl CardoConfig {
    /// Projects declarative configuration into Primitive 1 (`Endpoint`) coordinates.
    pub fn to_endpoints(&self) -> Vec<Endpoint> {
        let mut out = Vec::new();
        for route in &self.ingress.routes {
            out.push(Endpoint {
                id: format!("ingress:{}", route.id),
                kind: EndpointKind::CloudflareIngress,
                plane: Plane::Yang,
                address: format!("https://{}{}", route.host, route.path_prefix),
                transport: TransportKind::Https,
                tls: true,
                auth_ref: Some(route.auth_mode.as_str().to_string()),
                health: HealthStatus::Unknown,
                labels: BTreeMap::from([
                    ("track".to_string(), route.track.clone()),
                    ("target".to_string(), route.target_url.clone()),
                ]),
            });
        }
        for up in &self.ai_pipe.upstreams {
            let tls = up.url.starts_with("https://");
            out.push(Endpoint {
                id: up.id.clone(),
                kind: up.kind,
                plane: Plane::Yang,
                address: up.url.clone(),
                transport: if up.kind == EndpointKind::McpUpstream {
                    TransportKind::StreamableHttp
                } else if tls {
                    TransportKind::Https
                } else {
                    TransportKind::Http
                },
                tls,
                auth_ref: up.auth_secret_ref.as_ref().map(|s| s.as_str().to_string()),
                health: HealthStatus::Unknown,
                labels: BTreeMap::from([(
                    "auth_mode".to_string(),
                    up.auth_mode.as_str().to_string(),
                )]),
            });
        }
        for node in &self.mesh.nodes {
            let addr = node
                .tailscale_ip
                .clone()
                .or_else(|| node.address.clone())
                .unwrap_or_default();
            out.push(Endpoint {
                id: format!("node:{}", node.id),
                kind: EndpointKind::RemoteNode,
                plane: Plane::Yin,
                address: addr,
                transport: TransportKind::Https,
                tls: true,
                auth_ref: self
                    .identity
                    .probe_hmac_secret
                    .as_ref()
                    .map(|s| s.as_str().to_string()),
                health: HealthStatus::Unknown,
                labels: BTreeMap::from([("role".to_string(), node.role.clone())]),
            });
        }
        out
    }

    /// Projects declarative AI Pipe profiles & model aliases into Primitive 2 (`Policy`) contracts.
    pub fn to_policies(&self) -> Vec<Policy> {
        let model_map: BTreeMap<String, String> = self
            .ai_pipe
            .model_aliases
            .iter()
            .map(|m| {
                (
                    m.alias.clone(),
                    format!("{}:{}", m.upstream_id, m.upstream_model),
                )
            })
            .collect();

        let mut policies: Vec<Policy> = self
            .ai_pipe
            .mcp_profiles
            .iter()
            .map(|p| Policy {
                id: p.id.clone(),
                scope: p.path.clone(),
                allow_tools: p.allow_tools.clone(),
                deny_tools: p.deny_tools.clone(),
                strip_headers: p.strip_headers.clone(),
                inject_headers: p.inject_headers.clone(),
                max_response_bytes: p.max_response_bytes,
                rate_limit_rpm: p.rate_limit_rpm,
                model_aliases: BTreeMap::new(),
                redact_rules: self.vault.extra_redact_patterns.clone(),
                read_only: p.read_only,
            })
            .collect();

        if !model_map.is_empty() {
            policies.push(Policy {
                id: "model_contracts".to_string(),
                scope: "/v1/*".to_string(),
                allow_tools: Vec::new(),
                deny_tools: Vec::new(),
                strip_headers: Vec::new(),
                inject_headers: BTreeMap::new(),
                max_response_bytes: None,
                rate_limit_rpm: None,
                model_aliases: model_map,
                redact_rules: self.vault.extra_redact_patterns.clone(),
                read_only: false,
            });
        }

        policies
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn classify_outbound_lane_deterministic_edge_cases() {
        let cfg = OutboundConfig::default();
        assert_eq!(
            classify_outbound_lane("http://127.0.0.1:8080/healthz", &cfg),
            OutboundLane::LoopbackOrLan
        );
        assert_eq!(
            classify_outbound_lane("http://[::1]:19420/api", &cfg),
            OutboundLane::LoopbackOrLan
        );
        assert_eq!(
            classify_outbound_lane("https://node.tailnet.ts.net/v1", &cfg),
            OutboundLane::Tailnet
        );
        assert_eq!(
            classify_outbound_lane("http://100.64.0.10:8080/ping", &cfg),
            OutboundLane::Tailnet
        );
        assert_eq!(
            classify_outbound_lane("https://api.openai.com/v1/chat", &cfg),
            OutboundLane::External
        );
        // Subdomain suffix boundary must not match lookalike suffix without dot boundary.
        let mut custom = cfg.clone();
        custom.bypass_domains = vec![".internal.example".to_string()];
        assert_eq!(
            classify_outbound_lane("https://svc.internal.example/a", &custom),
            OutboundLane::LoopbackOrLan
        );
        assert_eq!(
            classify_outbound_lane("https://evilinternal.example/a", &custom),
            OutboundLane::External
        );
        // Empty or malformed URLs never panic.
        let _ = classify_outbound_lane("", &custom);
        let _ = classify_outbound_lane("://bad-url", &custom);
    }

    #[test]
    fn cardo_config_default_security_and_enum_fail_closed_invariants() {
        let cfg = CardoConfig::default();
        assert_eq!(cfg.server.bind_host, "127.0.0.1");
        assert!(AuthSchemeRequirement::from_str("unknown_scheme").is_err());
        assert!(UpstreamAuthMode::from_str("plaintext_magic").is_err());
        assert!(RegistrationMode::from_str("open_everything").is_err());
        assert!(ExternalOAuthKind::from_str("fake_provider").is_err());
    }
}
