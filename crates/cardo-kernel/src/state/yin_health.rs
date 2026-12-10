use cardo_core::anomaly::{
    AnomalyCluster, BoundedAnomalyRollup, DEFAULT_MAX_ANOMALY_CLUSTERS, DEFAULT_MAX_EXCERPT_BYTES,
    DEFAULT_MAX_RING_ENTRIES,
};
use cardo_core::model::{
    AlertBannerItem, HubSnapshot, NetworkSnapshot, ProbeHeartbeat, ProbeLogBatch, Severity,
};
use cardo_core::redact::scrub_text;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const MAX_YIN_PROJECTION_NODES: usize = 128;
pub const MAX_YIN_PROJECTION_ALERTS: usize = 64;
pub const MAX_YIN_PROJECTION_CLUSTERS: usize = DEFAULT_MAX_ANOMALY_CLUSTERS;
pub const MAX_YIN_PROJECTION_BATCH_RECORDS: usize = 1_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct YinQueueHealthSummary {
    pub pulse_depth: usize,
    pub pulse_capacity: usize,
    pub pulse_utilization_pct: u8,
    pub dropped_events: u64,
    pub status: Severity,
}

impl Default for YinQueueHealthSummary {
    fn default() -> Self {
        Self::compute(0, 1, 0)
    }
}

impl YinQueueHealthSummary {
    pub fn compute(pulse_depth: usize, pulse_capacity: usize, dropped_events: u64) -> Self {
        let cap = pulse_capacity.max(1);
        let depth = pulse_depth.min(cap);
        let pct = ((depth.saturating_mul(100)) / cap).min(100) as u8;
        let status = if pct >= 90 {
            Severity::Critical
        } else if pct >= 75 || dropped_events > 0 {
            Severity::Warn
        } else {
            Severity::Ok
        };
        Self {
            pulse_depth: depth,
            pulse_capacity: cap,
            pulse_utilization_pct: pct,
            dropped_events,
            status,
        }
    }
}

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
    pub queue_health: YinQueueHealthSummary,
    #[serde(default)]
    pub total_probe_log_events: u64,
    #[serde(default)]
    pub anomaly_probe_log_events: u64,
    #[serde(default)]
    pub dropped_anomaly_clusters: u64,
    #[serde(default)]
    pub nodes: Vec<YinNodeHealthSummary>,
    #[serde(default)]
    pub alerts: Vec<AlertBannerItem>,
    #[serde(default)]
    pub anomaly_clusters: Vec<AnomalyCluster>,
}

fn finite_opt(v: Option<f64>) -> Option<f64> {
    v.filter(|x| x.is_finite())
}

impl YinHealthProjection {
    pub fn initial(rss_kib: Option<u64>, pulse_capacity: usize) -> Self {
        Self {
            status: "initializing".to_string(),
            overall: Severity::Unknown,
            generated_at: Utc::now(),
            snapshot_seq: 0,
            initialized: false,
            node_count: 0,
            reachable_nodes: 0,
            unhealthy_nodes: 0,
            active_streams: 0,
            dropped_events: 0,
            rss_kib,
            queue_health: YinQueueHealthSummary::compute(0, pulse_capacity, 0),
            total_probe_log_events: 0,
            anomaly_probe_log_events: 0,
            dropped_anomaly_clusters: 0,
            nodes: Vec::new(),
            alerts: Vec::new(),
            anomaly_clusters: Vec::new(),
        }
    }

    pub fn from_snapshots(
        &self,
        snapshot_seq: u64,
        hub: &HubSnapshot,
        net: &NetworkSnapshot,
        active_streams: usize,
        queue_health: YinQueueHealthSummary,
        rss_kib: Option<u64>,
    ) -> Self {
        let mut nodes: Vec<YinNodeHealthSummary> = net
            .nodes
            .iter()
            .take(MAX_YIN_PROJECTION_NODES)
            .map(|n| {
                let disk_max_used_pct = n.disks.iter().map(|d| d.used_pct).max();
                let disk_severity = n.disks.iter().fold(Severity::Ok, |acc, d| {
                    Severity::max_severity(acc, d.severity)
                });
                let active_services = n.services.iter().filter(|s| s.active).count();
                YinNodeHealthSummary {
                    node_id: scrub_text(&n.id),
                    role: scrub_text(&n.role),
                    reachable: n.reachable,
                    cpu_user_pct: finite_opt(n.cpu_user_pct),
                    cpu_steal_pct: finite_opt(n.cpu_steal_pct),
                    mem_used_mib: n.mem_used_mib,
                    mem_total_mib: n.mem_total_mib,
                    disk_max_used_pct,
                    disk_severity,
                    active_services,
                    total_services: n.services.len(),
                    last_seen: n.last_seen,
                }
            })
            .collect();
        nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));

        let alerts: Vec<AlertBannerItem> = hub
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

        let overall = Severity::max_severity(hub.overall, queue_health.status);

        Self::finalize(
            snapshot_seq,
            overall,
            nodes,
            alerts,
            self.anomaly_clusters.clone(),
            self.total_probe_log_events,
            self.anomaly_probe_log_events,
            self.dropped_anomaly_clusters,
            active_streams,
            queue_health,
            rss_kib,
        )
    }

    pub fn with_ingested_heartbeat(
        &self,
        snapshot_seq: u64,
        hb: &ProbeHeartbeat,
        active_streams: usize,
        queue_health: YinQueueHealthSummary,
        rss_kib: Option<u64>,
    ) -> Self {
        let disk_max_used_pct = hb.disks.iter().map(|d| d.used_pct).max();
        let disk_severity = hb.disks.iter().fold(Severity::Ok, |acc, d| {
            Severity::max_severity(acc, d.severity)
        });
        let active_services = hb.services.iter().filter(|s| s.active).count();
        let clean_id = scrub_text(&hb.node_id);

        let updated_node = YinNodeHealthSummary {
            node_id: clean_id.clone(),
            role: scrub_text(&hb.role),
            reachable: true,
            cpu_user_pct: finite_opt(Some(hb.cpu_user_pct)),
            cpu_steal_pct: finite_opt(Some(hb.cpu_steal_pct)),
            mem_used_mib: Some(hb.mem_used_mib),
            mem_total_mib: Some(hb.mem_total_mib),
            disk_max_used_pct,
            disk_severity,
            active_services,
            total_services: hb.services.len(),
            last_seen: hb.timestamp,
        };

        let mut nodes = self.nodes.clone();
        if let Some(existing) = nodes.iter_mut().find(|n| n.node_id == clean_id) {
            *existing = updated_node;
        } else if nodes.len() < MAX_YIN_PROJECTION_NODES {
            nodes.push(updated_node);
        }
        nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));

        let base_overall = if self.initialized {
            self.overall
        } else {
            Severity::Ok
        };
        let overall = nodes.iter().fold(
            Severity::max_severity(base_overall, queue_health.status),
            |acc, n| {
                let svc_sev = if n.total_services > n.active_services {
                    Severity::Warn
                } else {
                    Severity::Ok
                };
                Severity::max_severity(acc, Severity::max_severity(n.disk_severity, svc_sev))
            },
        );

        Self::finalize(
            snapshot_seq,
            overall,
            nodes,
            self.alerts.clone(),
            self.anomaly_clusters.clone(),
            self.total_probe_log_events,
            self.anomaly_probe_log_events,
            self.dropped_anomaly_clusters,
            active_streams,
            queue_health,
            rss_kib,
        )
    }

    pub fn with_ingested_probe_logs(
        &self,
        snapshot_seq: u64,
        batch: &ProbeLogBatch,
        active_streams: usize,
        queue_health: YinQueueHealthSummary,
        rss_kib: Option<u64>,
    ) -> Self {
        let mut rollup = BoundedAnomalyRollup::from_state(
            MAX_YIN_PROJECTION_CLUSTERS,
            DEFAULT_MAX_RING_ENTRIES,
            DEFAULT_MAX_EXCERPT_BYTES,
            self.total_probe_log_events,
            self.anomaly_probe_log_events,
            self.dropped_anomaly_clusters,
            &self.anomaly_clusters,
        );

        let mut batch_max_sev = Severity::Ok;
        for rec in batch.records.iter().take(MAX_YIN_PROJECTION_BATCH_RECORDS) {
            let sev = rollup.ingest_with_severity(&rec.service, &rec.message, rec.severity, rec.ts);
            batch_max_sev = Severity::max_severity(batch_max_sev, sev);
        }

        let summary = rollup.summary();
        let base_overall = if self.initialized {
            self.overall
        } else {
            Severity::Ok
        };
        let overall = Severity::max_severity(
            Severity::max_severity(base_overall, batch_max_sev),
            queue_health.status,
        );

        Self::finalize(
            snapshot_seq,
            overall,
            self.nodes.clone(),
            self.alerts.clone(),
            summary.clusters,
            summary.total_ingested,
            summary.anomaly_events,
            summary.dropped_clusters,
            active_streams,
            queue_health,
            rss_kib,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize(
        snapshot_seq: u64,
        overall: Severity,
        nodes: Vec<YinNodeHealthSummary>,
        alerts: Vec<AlertBannerItem>,
        anomaly_clusters: Vec<AnomalyCluster>,
        total_probe_log_events: u64,
        anomaly_probe_log_events: u64,
        dropped_anomaly_clusters: u64,
        active_streams: usize,
        queue_health: YinQueueHealthSummary,
        rss_kib: Option<u64>,
    ) -> Self {
        let node_count = nodes.len();
        let reachable_nodes = nodes.iter().filter(|n| n.reachable).count();
        let unhealthy_nodes = nodes
            .iter()
            .filter(|n| {
                !n.reachable
                    || matches!(n.disk_severity, Severity::Warn | Severity::Critical)
                    || n.active_services < n.total_services
            })
            .count();
        let status = match overall {
            Severity::Critical => "critical",
            Severity::Warn => "warn",
            Severity::Ok => "ok",
            Severity::Unknown => "ok",
        }
        .to_string();
        let dropped_events = queue_health.dropped_events;

        Self {
            status,
            overall,
            generated_at: Utc::now(),
            snapshot_seq,
            initialized: true,
            node_count,
            reachable_nodes,
            unhealthy_nodes,
            active_streams,
            dropped_events,
            rss_kib,
            queue_health,
            total_probe_log_events,
            anomaly_probe_log_events,
            dropped_anomaly_clusters,
            nodes,
            alerts,
            anomaly_clusters,
        }
    }
}
