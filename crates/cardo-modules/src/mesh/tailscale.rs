use super::*;

pub const MAX_TAILSCALE_PEERS: usize = 1024;
pub const MAX_TAILSCALE_EXPOSURES: usize = 256;
const MAX_TAILSCALE_RAW_PEERS: usize = MAX_TAILSCALE_PEERS * 4;
const MAX_TAILSCALE_RAW_EXPOSURES: usize = MAX_TAILSCALE_EXPOSURES * 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscalePeerInfo {
    pub hostname: String,
    pub tailscale_ip: String,
    pub online: bool,
    pub active: bool,
    pub relay: Option<String>,
}

pub fn parse_tailscale_status(v: &Value) -> (bool, Option<String>, Vec<TailscalePeerInfo>) {
    let online = v.get("BackendState").and_then(Value::as_str) == Some("Running");
    let self_ip = v
        .pointer("/Self/TailscaleIPs/0")
        .and_then(Value::as_str)
        .map(String::from);

    let mut peers = Vec::new();
    if let Some(peer_map) = v.get("Peer").and_then(Value::as_object) {
        peers.reserve(peer_map.len().min(MAX_TAILSCALE_RAW_PEERS));
        for p in peer_map.values().take(MAX_TAILSCALE_RAW_PEERS) {
            let relay = p
                .get("Relay")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            peers.push(TailscalePeerInfo {
                hostname: p
                    .get("HostName")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string(),
                tailscale_ip: p
                    .pointer("/TailscaleIPs/0")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                online: p.get("Online").and_then(Value::as_bool).unwrap_or(false),
                active: p.get("Active").and_then(Value::as_bool).unwrap_or(false),
                relay,
            });
        }
        peers.sort_by(|a, b| {
            b.online
                .cmp(&a.online)
                .then_with(|| a.hostname.cmp(&b.hostname))
                .then_with(|| a.tailscale_ip.cmp(&b.tailscale_ip))
        });
        peers.truncate(MAX_TAILSCALE_PEERS);
    }

    (online, self_ip, peers)
}

pub fn parse_tailscale_serve_exposures(v: &Value) -> Vec<TailscaleExposure> {
    let mut funnel_hosts = HashSet::new();
    if let Some(af) = v.get("AllowFunnel").and_then(Value::as_object) {
        for (host_port, enabled) in af.iter().take(MAX_TAILSCALE_RAW_EXPOSURES) {
            if enabled.as_bool() == Some(true) {
                funnel_hosts.insert(host_port.clone());
            }
        }
    }

    let mut entries = Vec::new();
    if let Some(web) = v.get("Web").and_then(Value::as_object) {
        entries.reserve(web.len().min(MAX_TAILSCALE_RAW_EXPOSURES));
        for (host_port, cfg) in web.iter().take(MAX_TAILSCALE_RAW_EXPOSURES) {
            let (dns_name, port) = match host_port.rsplit_once(':') {
                Some((host, port_str)) => (
                    Some(host.to_string()),
                    port_str.parse::<u16>().unwrap_or(443),
                ),
                None => (Some(host_port.clone()), 443),
            };
            let is_funnel = funnel_hosts.contains(host_port);
            let target = cfg
                .get("Handlers")
                .and_then(Value::as_object)
                .and_then(|h| h.values().next())
                .and_then(|h| h.get("Proxy"))
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();

            entries.push(TailscaleExposure {
                port,
                exposure: if is_funnel {
                    ExposureKind::TailscaleFunnel
                } else {
                    ExposureKind::TailnetOnly
                },
                protocol: "https".to_string(),
                target,
                dns_name,
                note: if is_funnel {
                    "Public Funnel ON — ensure upstream auth".to_string()
                } else {
                    "Tailscale Serve (tailnet only)".to_string()
                },
            });
        }
    }
    entries.sort_by(|a, b| {
        a.port
            .cmp(&b.port)
            .then_with(|| a.dns_name.cmp(&b.dns_name))
            .then_with(|| a.target.cmp(&b.target))
    });
    entries.truncate(MAX_TAILSCALE_EXPOSURES);
    entries
}
