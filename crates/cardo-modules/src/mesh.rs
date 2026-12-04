//! 巽 (`MeshSlot`) — Local host telemetry collection (`cardo_core::telemetry`),
//! Tailscale status & `tailscale serve status --json` exposure truth via
//! `cardo_core::exec::run_cmd`, edge `ProbeHeartbeat` store with staleness
//! detection, and `NetworkSnapshot` assembly.

use anyhow::{Result, bail};
use async_trait::async_trait;
use cardo_core::config::MeshConfig;
#[cfg_attr(target_os = "android", allow(unused_imports))]
use cardo_core::exec::run_cmd;
use cardo_core::model::{
    DiskUsageView, ExposureKind, IngressRouteView, NetworkSnapshot, NodeSource, NodeStatus,
    ProbeHeartbeat, ServiceUnitStatus, Severity, TailscaleExposure,
};
use cardo_core::module::{
    Capability, CapabilityGuard, MeshSlot, ModuleManifest, SandboxGuard, SlotHealth,
};
#[cfg_attr(target_os = "android", allow(unused_imports))]
use cardo_core::telemetry::{
    BYTES_PER_MIB, CpuSample, compute_cpu_pcts, is_valid_unit_name, parse_df_all_mounts,
    read_cpu_cores, read_hostname, read_loadavg, read_meminfo, read_proc_stat_cpu,
    read_self_rss_kib, read_uptime_secs, round1, strip_service_suffix,
};
use chrono::{DateTime, Utc};
#[cfg_attr(target_os = "android", allow(unused_imports))]
use futures_util::future::join_all;
use serde_json::Value;
#[cfg_attr(target_os = "android", allow(unused_imports))]
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Mutex, RwLock};

#[derive(Debug, Clone)]
struct StoredHeartbeat {
    heartbeat: ProbeHeartbeat,
    received_at: DateTime<Utc>,
}

/// Summary of a Tailscale peer parsed from `tailscale status --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscalePeerInfo {
    pub hostname: String,
    pub tailscale_ip: String,
    pub online: bool,
    pub active: bool,
    pub relay: Option<String>,
}

/// Builtin 巽 (`MeshSlot`) implementation.
pub struct DefaultMesh {
    manifest: ModuleManifest,
    guard: CapabilityGuard,
    config: MeshConfig,
    prev_cpu: Mutex<Option<CpuSample>>,
    heartbeats: RwLock<BTreeMap<String, StoredHeartbeat>>,
}

impl DefaultMesh {
    pub fn new(manifest: ModuleManifest, config: MeshConfig) -> Self {
        let guard = CapabilityGuard::from_manifest(&manifest);
        let initial_cpu = read_proc_stat_cpu("cpu");
        Self {
            manifest,
            guard,
            config,
            prev_cpu: Mutex::new(initial_cpu),
            heartbeats: RwLock::new(BTreeMap::new()),
        }
    }

    /// Inserts a heartbeat with an explicit `received_at` timestamp (useful for
    /// deterministic staleness tests).
    pub fn ingest_probe_heartbeat_at(
        &self,
        heartbeat: ProbeHeartbeat,
        received_at: DateTime<Utc>,
    ) -> Result<()> {
        let node_id = heartbeat.node_id.trim();
        if node_id.is_empty() {
            bail!("probe heartbeat node_id must not be empty");
        }
        let mut store = self
            .heartbeats
            .write()
            .map_err(|_| anyhow::anyhow!("mesh heartbeat lock poisoned"))?;
        store.insert(
            node_id.to_string(),
            StoredHeartbeat {
                heartbeat,
                received_at,
            },
        );
        Ok(())
    }

    async fn collect_local_disks(&self) -> Vec<DiskUsageView> {
        #[cfg(target_os = "android")]
        {
            return Vec::new();
        }
        #[cfg(not(target_os = "android"))]
        {
            let Ok(out) = run_cmd("df", &["-PB1"], None, 4).await else {
                return Vec::new();
            };
            if out.status_code != 0 {
                return Vec::new();
            }
            let all = parse_df_all_mounts(&out.stdout);
            let wanted: Vec<&str> = if self.config.mounts.is_empty() {
                vec!["/"]
            } else {
                self.config.mounts.iter().map(String::as_str).collect()
            };

            let mut selected = Vec::new();
            for mount in wanted {
                if let Some(df) = all.iter().find(|row| row.mount == mount) {
                    let severity = if df.used_pct >= self.config.disk_critical_pct {
                        Severity::Critical
                    } else if df.used_pct >= self.config.disk_warn_pct {
                        Severity::Warn
                    } else {
                        Severity::Ok
                    };
                    selected.push(DiskUsageView {
                        mount: df.mount.clone(),
                        filesystem: df.filesystem.clone(),
                        total_gib: df.total_gib,
                        used_gib: df.used_gib,
                        avail_gib: df.avail_gib,
                        used_pct: df.used_pct,
                        severity,
                    });
                }
            }
            selected
        }
    }

    async fn collect_local_services(&self) -> Vec<ServiceUnitStatus> {
        #[cfg(target_os = "android")]
        {
            return Vec::new();
        }
        #[cfg(not(target_os = "android"))]
        {
            let user_env = std::env::var("XDG_RUNTIME_DIR")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(|dir| HashMap::from([("XDG_RUNTIME_DIR".to_string(), dir)]));

            let sys_futs = self
                .config
                .system_units
                .iter()
                .filter(|u| is_valid_unit_name(u))
                .map(|u| inspect_systemd_unit(u, false, None));
            let usr_futs = self
                .config
                .user_units
                .iter()
                .filter(|u| is_valid_unit_name(u))
                .map(|u| inspect_systemd_unit(u, true, user_env.as_ref()));

            let (sys_svcs, usr_svcs) = tokio::join!(join_all(sys_futs), join_all(usr_futs));
            let mut out = Vec::with_capacity(sys_svcs.len() + usr_svcs.len());
            out.extend(sys_svcs);
            out.extend(usr_svcs);
            out
        }
    }

    async fn collect_tailscale_full(
        &self,
    ) -> (
        bool,
        Option<String>,
        Vec<TailscalePeerInfo>,
        Vec<TailscaleExposure>,
    ) {
        if !self.config.tailscale_enabled {
            return (false, None, Vec::new(), Vec::new());
        }
        if self
            .guard
            .check_capability(Capability::ReadTailscale)
            .is_err()
        {
            return (false, None, Vec::new(), Vec::new());
        }
        #[cfg(target_os = "android")]
        {
            return (false, None, Vec::new(), Vec::new());
        }
        #[cfg(not(target_os = "android"))]
        {
            let (ts_status, ts_serve) = tokio::join!(
                run_cmd("tailscale", &["status", "--json"], None, 4),
                run_cmd("tailscale", &["serve", "status", "--json"], None, 4),
            );

            let (online, self_ip, peers) = match ts_status {
                Ok(out) if out.status_code == 0 => serde_json::from_str::<Value>(&out.stdout)
                    .ok()
                    .map(|v| parse_tailscale_status(&v))
                    .unwrap_or((false, None, Vec::new())),
                _ => (false, None, Vec::new()),
            };

            let exposures = match ts_serve {
                Ok(out) if out.status_code == 0 => serde_json::from_str::<Value>(&out.stdout)
                    .ok()
                    .map(|v| parse_tailscale_serve_exposures(&v))
                    .unwrap_or_default(),
                _ => Vec::new(),
            };

            (online, self_ip, peers, exposures)
        }
    }
}

#[cfg_attr(target_os = "android", allow(dead_code))]
async fn inspect_systemd_unit(
    unit: &str,
    user: bool,
    envs: Option<&HashMap<String, String>>,
) -> ServiceUnitStatus {
    let args: Vec<&str> = if user {
        vec![
            "--user",
            "show",
            unit,
            "--property=ActiveState,MemoryCurrent",
        ]
    } else {
        vec!["show", unit, "--property=ActiveState,MemoryCurrent"]
    };

    let (state, mem_mib) = match run_cmd("systemctl", &args, envs, 4).await {
        Ok(out) if out.status_code == 0 => parse_systemd_show(&out.stdout),
        _ => ("unknown".to_string(), None),
    };

    ServiceUnitStatus {
        name: strip_service_suffix(unit).to_string(),
        scope: if user {
            "user".to_string()
        } else {
            "system".to_string()
        },
        active: state == "active",
        state,
        memory_mib: mem_mib,
        latency_ms: None,
    }
}

#[cfg_attr(target_os = "android", allow(dead_code))]
fn parse_systemd_show(stdout: &str) -> (String, Option<f64>) {
    let mut state = "unknown".to_string();
    let mut mem_mib = None;
    for line in stdout.lines() {
        if let Some(v) = line.strip_prefix("ActiveState=") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                state = trimmed.to_string();
            }
        } else if let Some(v) = line.strip_prefix("MemoryCurrent=")
            && let Ok(bytes) = v.trim().parse::<u64>()
            && bytes < u64::MAX / 2
        {
            mem_mib = Some(round1(bytes as f64 / BYTES_PER_MIB));
        }
    }
    (state, mem_mib)
}

/// Parses `tailscale status --json` into `(online, self_ip, peers)`.
pub fn parse_tailscale_status(v: &Value) -> (bool, Option<String>, Vec<TailscalePeerInfo>) {
    let online = v.get("BackendState").and_then(Value::as_str) == Some("Running");
    let self_ip = v
        .pointer("/Self/TailscaleIPs/0")
        .and_then(Value::as_str)
        .map(String::from);

    let mut peers = Vec::new();
    if let Some(peer_map) = v.get("Peer").and_then(Value::as_object) {
        for p in peer_map.values() {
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
        peers.sort_by(|a, b| b.online.cmp(&a.online).then(a.hostname.cmp(&b.hostname)));
    }

    (online, self_ip, peers)
}

/// Parses `tailscale serve status --json`, explicitly distinguishing public
/// `TailscaleFunnel` (`AllowFunnel=true`) from `TailnetOnly`.
pub fn parse_tailscale_serve_exposures(v: &Value) -> Vec<TailscaleExposure> {
    let mut funnel_hosts = HashSet::new();
    if let Some(af) = v.get("AllowFunnel").and_then(Value::as_object) {
        for (host_port, enabled) in af {
            if enabled.as_bool() == Some(true) {
                funnel_hosts.insert(host_port.clone());
            }
        }
    }

    let mut entries = Vec::new();
    if let Some(web) = v.get("Web").and_then(Value::as_object) {
        for (host_port, cfg) in web {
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
    entries.sort_by_key(|e| e.port);
    entries
}

#[async_trait]
impl MeshSlot for DefaultMesh {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        if self
            .guard
            .check_capability(Capability::ReadTelemetry)
            .is_err()
        {
            return SlotHealth::Degraded {
                reason: "missing ReadTelemetry capability".to_string(),
            };
        }
        SlotHealth::Healthy
    }

    async fn collect_local_node(&self) -> Result<NodeStatus> {
        let curr_cpu = read_proc_stat_cpu("cpu");
        let (cpu_user_pct, cpu_system_pct, cpu_steal_pct) = {
            let mut prev = self
                .prev_cpu
                .lock()
                .map_err(|_| anyhow::anyhow!("cpu sample lock poisoned"))?;
            let res = match (*prev, curr_cpu) {
                (Some(p), Some(c)) => {
                    let (u, s, st, _idle) = compute_cpu_pcts(p, c);
                    (Some(u), Some(s), Some(st))
                }
                _ => (Some(0.0), Some(0.0), Some(0.0)),
            };
            if curr_cpu.is_some() {
                *prev = curr_cpu;
            }
            res
        };

        let hostname = read_hostname(&self.config.node_id);
        let cpu_cores = read_cpu_cores();
        let (load_1m, _, _) = read_loadavg();
        let mem = read_meminfo();
        let uptime_secs = read_uptime_secs();
        let rss_kib = read_self_rss_kib();
        let (disks, services) =
            tokio::join!(self.collect_local_disks(), self.collect_local_services());

        Ok(NodeStatus {
            id: self.config.node_id.clone(),
            display_name: hostname,
            role: "hub".to_string(),
            source: NodeSource::Local,
            reachable: true,
            tailscale_ip: None,
            tailscale_relay: None,
            rtt_ms: Some(0.0),
            cpu_cores: Some(cpu_cores),
            cpu_user_pct,
            cpu_system_pct,
            cpu_steal_pct,
            load_1m: Some(round1(load_1m)),
            mem_used_mib: Some(mem.mem_used_mib),
            mem_total_mib: Some(mem.mem_total_mib),
            uptime_secs: Some(uptime_secs),
            disks,
            services,
            rss_kib,
            last_seen: Utc::now(),
            error: None,
        })
    }

    async fn collect_tailscale_exposures(
        &self,
    ) -> Result<(bool, Option<String>, Vec<TailscaleExposure>)> {
        let (online, self_ip, _peers, exposures) = self.collect_tailscale_full().await;
        Ok((online, self_ip, exposures))
    }

    fn ingest_probe_heartbeat(&self, heartbeat: ProbeHeartbeat) -> Result<()> {
        DefaultMesh::ingest_probe_heartbeat_at(self, heartbeat, Utc::now())
    }

    fn ingest_probe_heartbeat_at(
        &self,
        heartbeat: ProbeHeartbeat,
        received_at: DateTime<Utc>,
    ) -> Result<()> {
        DefaultMesh::ingest_probe_heartbeat_at(self, heartbeat, received_at)
    }

    async fn network_snapshot(
        &self,
        ingress_routes: Vec<IngressRouteView>,
    ) -> Result<NetworkSnapshot> {
        let (mut local_node, (ts_online, ts_self_ip, ts_peers, ts_exposures)) =
            tokio::join!(self.collect_local_node(), self.collect_tailscale_full());

        let local_node = {
            if let Ok(ref mut n) = local_node {
                n.tailscale_ip = ts_self_ip.clone();
            }
            local_node?
        };

        let now = Utc::now();
        let stale_after = self.config.probe_stale_after_secs as i64;
        let mut nodes = vec![local_node];
        let mut seen_ids: HashSet<String> = HashSet::from([self.config.node_id.clone()]);

        // Add edge nodes that have sent ProbeHeartbeats (with staleness check).
        let stored_hbs: Vec<StoredHeartbeat> = self
            .heartbeats
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();

        for entry in stored_hbs {
            let hb = entry.heartbeat;
            let age_secs = (now - entry.received_at).num_seconds().max(0);
            let stale = age_secs > stale_after;
            let peer_match = hb
                .tailscale_ip
                .as_deref()
                .and_then(|ip| ts_peers.iter().find(|p| p.tailscale_ip == ip));
            let display_name = self
                .config
                .nodes
                .iter()
                .find(|n| n.id == hb.node_id)
                .map(|n| n.display_name.clone())
                .unwrap_or_else(|| hb.hostname.clone());

            seen_ids.insert(hb.node_id.clone());
            nodes.push(NodeStatus {
                id: hb.node_id,
                display_name,
                role: hb.role,
                source: NodeSource::Probe,
                reachable: !stale,
                tailscale_ip: hb.tailscale_ip,
                tailscale_relay: peer_match.and_then(|p| p.relay.clone()),
                rtt_ms: None,
                cpu_cores: Some(hb.cpu_cores),
                cpu_user_pct: Some(hb.cpu_user_pct),
                cpu_system_pct: Some(hb.cpu_system_pct),
                cpu_steal_pct: Some(hb.cpu_steal_pct),
                load_1m: Some(hb.load_1m),
                mem_used_mib: Some(hb.mem_used_mib),
                mem_total_mib: Some(hb.mem_total_mib),
                uptime_secs: Some(hb.uptime_secs),
                disks: hb.disks,
                services: hb.services,
                rss_kib: hb.rss_kib,
                last_seen: hb.timestamp,
                error: if stale {
                    Some(format!(
                        "probe heartbeat stale ({age_secs}s > {stale_after}s threshold)"
                    ))
                } else {
                    None
                },
            });
        }

        // Add configured inventory nodes not yet reporting via probe.
        for inv in &self.config.nodes {
            if seen_ids.contains(&inv.id) {
                continue;
            }
            let peer_match = inv
                .tailscale_ip
                .as_deref()
                .and_then(|ip| ts_peers.iter().find(|p| p.tailscale_ip == ip));
            let (source, reachable, relay) = match peer_match {
                Some(p) => (NodeSource::Tailscale, p.online, p.relay.clone()),
                None => (NodeSource::Inventory, false, None),
            };
            nodes.push(NodeStatus {
                id: inv.id.clone(),
                display_name: inv.display_name.clone(),
                role: inv.role.clone(),
                source,
                reachable,
                tailscale_ip: inv.tailscale_ip.clone(),
                tailscale_relay: relay,
                rtt_ms: None,
                cpu_cores: None,
                cpu_user_pct: None,
                cpu_system_pct: None,
                cpu_steal_pct: None,
                load_1m: None,
                mem_used_mib: None,
                mem_total_mib: None,
                uptime_secs: None,
                disks: Vec::new(),
                services: Vec::new(),
                rss_kib: None,
                last_seen: now,
                error: if reachable {
                    None
                } else {
                    Some("awaiting probe heartbeat".to_string())
                },
            });
        }

        Ok(NetworkSnapshot {
            generated_at: now,
            tailscale_online: ts_online,
            tailscale_self_ip: ts_self_ip,
            nodes,
            ingress_routes,
            tailscale_exposures: ts_exposures,
            workspace_id: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardo_core::config::MeshNodeConfig;
    use cardo_core::crypto::sha256_hex;
    use cardo_core::module::SlotKind;
    use chrono::Duration as ChronoDuration;

    fn test_manifest() -> ModuleManifest {
        ModuleManifest {
            id: "cardo.test.mesh".to_string(),
            version: "0.1.0".to_string(),
            slot: SlotKind::Mesh,
            sha256: sha256_hex(b"mesh"),
            ed25519_sig: String::new(),
            capabilities: vec![
                Capability::ReadConfig,
                Capability::ReadTelemetry,
                Capability::ReadTailscale,
            ],
            description: "test mesh".to_string(),
            builtin: true,
        }
    }

    #[test]
    fn parses_tailscale_status_and_serve_exposures_accurately() {
        let status_json = serde_json::json!({
            "BackendState": "Running",
            "Self": { "TailscaleIPs": ["100.64.0.10"] },
            "Peer": {
                "p1": { "HostName": "edge-b", "TailscaleIPs": ["100.64.0.20"], "Online": false, "Active": false, "Relay": "hkg" },
                "p2": { "HostName": "edge-a", "TailscaleIPs": ["100.64.0.11"], "Online": true, "Active": true, "Relay": "" }
            }
        });
        let (online, self_ip, peers) = parse_tailscale_status(&status_json);
        assert!(online);
        assert_eq!(self_ip.as_deref(), Some("100.64.0.10"));
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].hostname, "edge-a");
        assert!(peers[0].online);
        assert_eq!(peers[0].relay, None);
        assert_eq!(peers[1].relay.as_deref(), Some("hkg"));

        let serve_json = serde_json::json!({
            "Web": {
                "hub.example.ts.net:443": {
                    "Handlers": { "/": { "Proxy": "http://127.0.0.1:18080" } }
                },
                "hub.example.ts.net:8443": {
                    "Handlers": { "/": { "Proxy": "http://127.0.0.1:14242" } }
                }
            },
            "AllowFunnel": {
                "hub.example.ts.net:8443": true
            }
        });
        let exposures = parse_tailscale_serve_exposures(&serve_json);
        assert_eq!(exposures.len(), 2);
        assert_eq!(exposures[0].port, 443);
        assert_eq!(exposures[0].exposure, ExposureKind::TailnetOnly);
        assert_eq!(exposures[0].dns_name.as_deref(), Some("hub.example.ts.net"));
        assert_eq!(exposures[1].port, 8443);
        assert_eq!(exposures[1].exposure, ExposureKind::TailscaleFunnel);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn collects_local_node_tracks_fresh_and_stale_probes_and_merges_inventory() {
        let cfg = MeshConfig {
            node_id: "hub-test".to_string(),
            sample_interval_secs: 30,
            probe_stale_after_secs: 60,
            tailscale_enabled: false,
            system_units: Vec::new(),
            user_units: Vec::new(),
            mounts: vec!["/".to_string()],
            disk_warn_pct: 80,
            disk_critical_pct: 90,
            steal_warn_pct: 35.0,
            nodes: vec![
                MeshNodeConfig {
                    id: "edge-fresh".to_string(),
                    display_name: "Edge Fresh".to_string(),
                    role: "relay".to_string(),
                    tailscale_ip: Some("100.64.0.11".to_string()),
                    address: None,
                    expected_services: Vec::new(),
                },
                MeshNodeConfig {
                    id: "edge-unseen".to_string(),
                    display_name: "Edge Unseen".to_string(),
                    role: "workstation".to_string(),
                    tailscale_ip: Some("100.64.0.30".to_string()),
                    address: None,
                    expected_services: Vec::new(),
                },
            ],
        };

        let mesh = DefaultMesh::new(test_manifest(), cfg);
        let now = Utc::now();

        mesh.ingest_probe_heartbeat_at(
            ProbeHeartbeat {
                node_id: "edge-fresh".to_string(),
                hostname: "edge-fresh-host".to_string(),
                role: "relay".to_string(),
                tailscale_ip: Some("100.64.0.11".to_string()),
                cpu_cores: 2,
                cpu_user_pct: 10.0,
                cpu_system_pct: 2.0,
                cpu_steal_pct: 1.5,
                mem_used_mib: 120,
                mem_total_mib: 512,
                mem_avail_mib: 392,
                load_1m: 0.2,
                uptime_secs: 3600,
                rss_kib: Some(4096),
                disks: Vec::new(),
                services: Vec::new(),
                timestamp: now,
                workspace_id: None,
            },
            now,
        )
        .unwrap();

        mesh.ingest_probe_heartbeat_at(
            ProbeHeartbeat {
                node_id: "edge-stale".to_string(),
                hostname: "edge-stale-host".to_string(),
                role: "relay".to_string(),
                tailscale_ip: Some("100.64.0.12".to_string()),
                cpu_cores: 1,
                cpu_user_pct: 5.0,
                cpu_system_pct: 1.0,
                cpu_steal_pct: 0.0,
                mem_used_mib: 100,
                mem_total_mib: 512,
                mem_avail_mib: 412,
                load_1m: 0.1,
                uptime_secs: 7200,
                rss_kib: Some(3900),
                disks: Vec::new(),
                services: Vec::new(),
                timestamp: now - ChronoDuration::seconds(300),
                workspace_id: None,
            },
            now - ChronoDuration::seconds(300),
        )
        .unwrap();

        let snap = mesh.network_snapshot(Vec::new()).await.unwrap();
        assert!(!snap.tailscale_online);
        assert_eq!(snap.nodes.len(), 4);

        let local = snap.nodes.iter().find(|n| n.id == "hub-test").unwrap();
        assert!(local.reachable);
        assert_eq!(local.source, NodeSource::Local);
        assert!(local.cpu_cores.unwrap_or(0) >= 1);

        let fresh = snap.nodes.iter().find(|n| n.id == "edge-fresh").unwrap();
        assert!(fresh.reachable);
        assert_eq!(fresh.display_name, "Edge Fresh");
        assert!(fresh.error.is_none());

        let stale = snap.nodes.iter().find(|n| n.id == "edge-stale").unwrap();
        assert!(!stale.reachable);
        assert!(stale.error.as_deref().unwrap_or("").contains("stale"));

        let unseen = snap.nodes.iter().find(|n| n.id == "edge-unseen").unwrap();
        assert!(!unseen.reachable);
        assert_eq!(unseen.source, NodeSource::Inventory);
    }
}
