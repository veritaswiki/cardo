mod slot_impl;
mod tailscale;
#[cfg(test)]
mod tests;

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
#[cfg_attr(target_os = "android", allow(unused_imports))]
use tokio::sync::Semaphore;

pub const MAX_TRACKED_PROBE_HEARTBEATS: usize = 256;
pub const MAX_PROBE_NODE_ID_BYTES: usize = 128;
pub const MAX_CONCURRENT_UNIT_INSPECTIONS: usize = 8;

#[derive(Debug, Clone)]
pub(super) struct StoredHeartbeat {
    pub(super) heartbeat: ProbeHeartbeat,
    pub(super) received_at: DateTime<Utc>,
}

pub use tailscale::{
    MAX_TAILSCALE_EXPOSURES, MAX_TAILSCALE_PEERS, TailscalePeerInfo,
    parse_tailscale_serve_exposures, parse_tailscale_status,
};

pub struct DefaultMesh {
    pub(super) manifest: ModuleManifest,
    pub(super) guard: CapabilityGuard,
    pub(super) config: MeshConfig,
    prev_cpu: Mutex<Option<CpuSample>>,
    pub(super) heartbeats: RwLock<BTreeMap<String, StoredHeartbeat>>,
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

    pub fn ingest_probe_heartbeat_at(
        &self,
        heartbeat: ProbeHeartbeat,
        received_at: DateTime<Utc>,
    ) -> Result<()> {
        if heartbeat.node_id.bytes().any(|b| b.is_ascii_control()) {
            bail!("probe heartbeat node_id must not contain ASCII control characters");
        }
        let node_id = heartbeat.node_id.trim();
        if node_id.is_empty() {
            bail!("probe heartbeat node_id must not be empty");
        }
        if node_id.len() > MAX_PROBE_NODE_ID_BYTES {
            bail!(
                "probe heartbeat node_id exceeds maximum length of {MAX_PROBE_NODE_ID_BYTES} bytes"
            );
        }
        let mut store = self
            .heartbeats
            .write()
            .map_err(|_| anyhow::anyhow!("mesh heartbeat lock poisoned"))?;
        if !store.contains_key(node_id) {
            while store.len() >= MAX_TRACKED_PROBE_HEARTBEATS {
                let Some(evict_key) = store
                    .iter()
                    .min_by(|(key_a, val_a), (key_b, val_b)| {
                        val_a
                            .received_at
                            .cmp(&val_b.received_at)
                            .then_with(|| key_a.cmp(key_b))
                    })
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                store.remove(&evict_key);
            }
        }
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

            let semaphore = Semaphore::new(MAX_CONCURRENT_UNIT_INSPECTIONS);
            let sys_futs = self
                .config
                .system_units
                .iter()
                .filter(|u| is_valid_unit_name(u))
                .map(|u| inspect_systemd_unit(&semaphore, u, false, None));
            let usr_futs = self
                .config
                .user_units
                .iter()
                .filter(|u| is_valid_unit_name(u))
                .map(|u| inspect_systemd_unit(&semaphore, u, true, user_env.as_ref()));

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
    semaphore: &Semaphore,
    unit: &str,
    user: bool,
    envs: Option<&HashMap<String, String>>,
) -> ServiceUnitStatus {
    let Ok(_permit) = semaphore.acquire().await else {
        return ServiceUnitStatus {
            name: strip_service_suffix(unit).to_string(),
            scope: if user {
                "user".to_string()
            } else {
                "system".to_string()
            },
            active: false,
            state: "unknown".to_string(),
            memory_mib: None,
            latency_ms: None,
        };
    };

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
pub(super) fn parse_systemd_show(stdout: &str) -> (String, Option<f64>) {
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
