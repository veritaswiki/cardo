use cardo_core::model::{AlertBannerItem, HubSnapshot, NetworkSnapshot, ProbeHeartbeat, Severity};
use cardo_core::redact::scrub_text;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const MAX_YIN_PROJECTION_NODES: usize = 128;
pub const MAX_YIN_PROJECTION_ALERTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct YinNodeHealthSummary {
    pub node_id: String,
    pub role: String,
    pub reachable: bool,
    pub cpu_user_pct: Option<f64>,
    pub cpu_steal_pct: Option<f64>,
    pub mem_used_mib: Option<u64>,
    pub mem_total_mib: Option<u64>,
    pub disk_max_used_pct: Option<u8>,
    pub disk_severity: Severity,
    pub active_services: usize,
    pub total_services: usize,
    pub last_seen: DateTime<Utc>,
}

impl YinNodeHealthSummary {
    pub(crate) fn is_unhealthy(&self) -> bool {
        !self.reachable
            || matches!(self.disk_severity, Severity::Warn | Severity::Critical)
            || self.active_services < self.total_services
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct YinHealthProjection {
    pub status: String,
    pub overall: Severity,
    pub generated_at: DateTime<Utc>,
    pub snapshot_seq: u64,
    pub initialized: bool,
    pub node_count: usize,
    pub reachable_nodes: usize,
    pub unhealthy_nodes: usize,
    pub active_streams: usize,
    pub dropped_events: u64,
    pub rss_kib: Option<u64>,
    #[serde(default)]
    pub nodes: Vec<YinNodeHealthSummary>,
    #[serde(default)]
    pub alerts: Vec<AlertBannerItem>,
}

fn summarize_disks_and_services<D, S>(
    disks: &[D],
    disk_fn: impl Fn(&D) -> (u8, Severity),
    services: &[S],
    svc_active: impl Fn(&S) -> bool,
) -> (Option<u8>, Severity, usize, usize) {
    let (max_pct, sev) =
        disks
            .iter()
            .map(disk_fn)
            .fold((None::<u8>, Severity::Ok), |(m, s), (p, ds)| {
                (
                    Some(m.map_or(p, |cur| cur.max(p))),
                    Severity::max_severity(s, ds),
                )
            });
    (
        max_pct,
        sev,
        services.iter().filter(|s| svc_active(s)).count(),
        services.len(),
    )
}

impl YinHealthProjection {
    pub fn initial(rss_kib: Option<u64>) -> Self {
        Self {
            status: "initializing".to_string(),
            initialized: false,
            ..Self::finalize(0, Severity::Unknown, Vec::new(), Vec::new(), 0, 0, rss_kib)
        }
    }

    pub fn from_snapshots(
        snapshot_seq: u64,
        hub: &HubSnapshot,
        net: &NetworkSnapshot,
        active_streams: usize,
        dropped_events: u64,
        rss_kib: Option<u64>,
    ) -> Self {
        let mut nodes: Vec<_> = net
            .nodes
            .iter()
            .take(MAX_YIN_PROJECTION_NODES)
            .map(|n| {
                let (disk_max_used_pct, disk_severity, active_services, total_services) =
                    summarize_disks_and_services(
                        &n.disks,
                        |d| (d.used_pct, d.severity),
                        &n.services,
                        |s| s.active,
                    );
                YinNodeHealthSummary {
                    node_id: scrub_text(&n.id),
                    role: scrub_text(&n.role),
                    reachable: n.reachable,
                    cpu_user_pct: n.cpu_user_pct,
                    cpu_steal_pct: n.cpu_steal_pct,
                    mem_used_mib: n.mem_used_mib,
                    mem_total_mib: n.mem_total_mib,
                    disk_max_used_pct,
                    disk_severity,
                    active_services,
                    total_services,
                    last_seen: n.last_seen,
                }
            })
            .collect();
        nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        let alerts = hub
            .alerts
            .iter()
            .take(MAX_YIN_PROJECTION_ALERTS)
            .map(|a| AlertBannerItem {
                id: scrub_text(&a.id),
                severity: a.severity,
                source: scrub_text(&a.source),
                title: scrub_text(&a.title),
                detail: scrub_text(&a.detail),
                ts: a.ts,
            })
            .collect();
        Self::finalize(
            snapshot_seq,
            hub.overall,
            nodes,
            alerts,
            active_streams,
            dropped_events,
            rss_kib,
        )
    }

    pub fn with_ingested_heartbeat(
        &self,
        snapshot_seq: u64,
        hb: &ProbeHeartbeat,
        active_streams: usize,
        dropped_events: u64,
        rss_kib: Option<u64>,
    ) -> Self {
        let (disk_max_used_pct, disk_severity, active_services, total_services) =
            summarize_disks_and_services(
                &hb.disks,
                |d| (d.used_pct, d.severity),
                &hb.services,
                |s| s.active,
            );
        let clean_id = scrub_text(&hb.node_id);
        let node = YinNodeHealthSummary {
            node_id: clean_id.clone(),
            role: scrub_text(&hb.role),
            reachable: true,
            cpu_user_pct: Some(hb.cpu_user_pct),
            cpu_steal_pct: Some(hb.cpu_steal_pct),
            mem_used_mib: Some(hb.mem_used_mib),
            mem_total_mib: Some(hb.mem_total_mib),
            disk_max_used_pct,
            disk_severity,
            active_services,
            total_services,
            last_seen: hb.timestamp,
        };
        let mut nodes = self.nodes.clone();
        if let Some(existing) = nodes.iter_mut().find(|n| n.node_id == clean_id) {
            *existing = node;
        } else if nodes.len() < MAX_YIN_PROJECTION_NODES {
            nodes.push(node);
        }
        nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        let base = if self.initialized {
            self.overall
        } else {
            Severity::Ok
        };
        let overall = nodes.iter().fold(base, |acc, n| {
            let svc = if n.total_services > n.active_services {
                Severity::Warn
            } else {
                Severity::Ok
            };
            Severity::max_severity(acc, Severity::max_severity(n.disk_severity, svc))
        });
        Self::finalize(
            snapshot_seq,
            overall,
            nodes,
            self.alerts.clone(),
            active_streams,
            dropped_events,
            rss_kib,
        )
    }

    fn finalize(
        snapshot_seq: u64,
        overall: Severity,
        nodes: Vec<YinNodeHealthSummary>,
        alerts: Vec<AlertBannerItem>,
        active_streams: usize,
        dropped_events: u64,
        rss_kib: Option<u64>,
    ) -> Self {
        let status = match overall {
            Severity::Critical => "critical",
            Severity::Warn => "warn",
            Severity::Ok | Severity::Unknown => "ok",
        };
        Self {
            status: status.to_string(),
            overall,
            generated_at: Utc::now(),
            snapshot_seq,
            initialized: true,
            node_count: nodes.len(),
            reachable_nodes: nodes.iter().filter(|n| n.reachable).count(),
            unhealthy_nodes: nodes.iter().filter(|n| n.is_unhealthy()).count(),
            active_streams,
            dropped_events,
            rss_kib,
            nodes,
            alerts,
        }
    }
}

#[cfg(test)]
#[path = "yin_health_tests.rs"]
mod tests;
