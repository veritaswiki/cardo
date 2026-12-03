//! 离 (`PortalSlot`) — Unified personal service directory, optimal-access URL
//! selection (TailnetDirect vs LocalLoopback vs CloudflarePublic), and Hub
//! snapshot assembly with severity & alert banner aggregation.

use anyhow::Result;
use async_trait::async_trait;
use cardo_core::CARDO_VERSION;
use cardo_core::config::{PortalConfig, PortalServiceConfig};
use cardo_core::model::{
    AlertBannerItem, HealthStatus, HubSnapshot, ModuleStatusView, PortalAccessBadge,
    PortalGroupView, PortalServiceView, Severity, UpdateStatusView,
};
use cardo_core::module::{
    Capability, CapabilityGuard, ModuleManifest, PortalSlot, SandboxGuard, SlotHealth,
};
use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;

#[derive(Debug, Clone)]
struct ServiceHealthSample {
    health: HealthStatus,
    latency_ms: Option<u64>,
    issue_badge: Option<String>,
}

/// Builtin 离 (`PortalSlot`) implementation.
pub struct DefaultPortal {
    manifest: ModuleManifest,
    guard: CapabilityGuard,
    config: PortalConfig,
    health_cache: RwLock<BTreeMap<String, ServiceHealthSample>>,
}

impl DefaultPortal {
    pub fn new(manifest: ModuleManifest, config: PortalConfig) -> Self {
        let guard = CapabilityGuard::from_manifest(&manifest);
        Self {
            manifest,
            guard,
            config,
            health_cache: RwLock::new(BTreeMap::new()),
        }
    }

    /// Updates the cached health observation for a portal service ID.
    pub fn update_service_health(
        &self,
        service_id: &str,
        health: HealthStatus,
        latency_ms: Option<u64>,
        issue_badge: Option<String>,
    ) {
        if let Ok(mut cache) = self.health_cache.write() {
            cache.insert(
                service_id.to_string(),
                ServiceHealthSample {
                    health,
                    latency_ms,
                    issue_badge,
                },
            );
        }
    }
}

/// Selects `(primary_url, fallback_url, access_badge)` for a portal service
/// given whether the Tailnet mesh is currently available.
pub fn select_optimal_access(
    svc: &PortalServiceConfig,
    tailnet_available: bool,
) -> (String, Option<String>, PortalAccessBadge) {
    let local = svc
        .local_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let tailnet = svc
        .tailnet_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let public = svc
        .public_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if tailnet_available {
        if let Some(t) = tailnet {
            let fallback = public.or(local).filter(|u| *u != t).map(String::from);
            return (t.to_string(), fallback, PortalAccessBadge::TailnetDirect);
        }
        if let Some(l) = local {
            let fallback = public.filter(|u| *u != l).map(String::from);
            return (l.to_string(), fallback, PortalAccessBadge::LocalLoopback);
        }
        if let Some(p) = public {
            return (p.to_string(), None, PortalAccessBadge::CloudflarePublic);
        }
    } else {
        if let Some(l) = local {
            let fallback = public.or(tailnet).filter(|u| *u != l).map(String::from);
            return (l.to_string(), fallback, PortalAccessBadge::LocalLoopback);
        }
        if let Some(p) = public {
            let fallback = tailnet.filter(|u| *u != p).map(String::from);
            return (p.to_string(), fallback, PortalAccessBadge::CloudflarePublic);
        }
        if let Some(t) = tailnet {
            return (t.to_string(), None, PortalAccessBadge::TailnetDirect);
        }
    }

    (String::new(), None, PortalAccessBadge::Offline)
}

fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Ok => 0,
        Severity::Unknown => 1,
        Severity::Warn => 2,
        Severity::Critical => 3,
    }
}

fn max_severity(a: Severity, b: Severity) -> Severity {
    if severity_rank(b) > severity_rank(a) {
        b
    } else {
        a
    }
}

#[async_trait]
impl PortalSlot for DefaultPortal {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        if self.guard.check_capability(Capability::ReadConfig).is_err() {
            return SlotHealth::Degraded {
                reason: "missing ReadConfig capability".to_string(),
            };
        }
        SlotHealth::Healthy
    }

    fn resolve_groups(&self, tailnet_available: bool) -> Vec<PortalGroupView> {
        let cache = self.health_cache.read().ok();
        self.config
            .groups
            .iter()
            .map(|group| {
                let services = group
                    .services
                    .iter()
                    .map(|svc| {
                        let (url, fallback_url, access_badge) =
                            select_optimal_access(svc, tailnet_available);
                        let sample = cache.as_ref().and_then(|c| c.get(&svc.id));
                        let (health, latency_ms, issue_badge) =
                            if access_badge == PortalAccessBadge::Offline {
                                (
                                    HealthStatus::Unhealthy,
                                    None,
                                    Some("no endpoint URL configured".to_string()),
                                )
                            } else if let Some(s) = sample {
                                (s.health, s.latency_ms, s.issue_badge.clone())
                            } else {
                                (HealthStatus::Healthy, None, None)
                            };

                        PortalServiceView {
                            id: svc.id.clone(),
                            name: svc.name.clone(),
                            group: group.id.clone(),
                            url,
                            fallback_url,
                            access_badge,
                            health,
                            latency_ms,
                            issue_badge,
                            endpoint_id: svc.endpoint_id.clone(),
                        }
                    })
                    .collect();

                PortalGroupView {
                    id: group.id.clone(),
                    title: group.title.clone(),
                    services,
                }
            })
            .collect()
    }

    async fn build_hub_snapshot(
        &self,
        active_streams: usize,
        dropped_events: u64,
        mut alerts: Vec<AlertBannerItem>,
        modules: Vec<ModuleStatusView>,
        update: UpdateStatusView,
        tailnet_available: bool,
    ) -> Result<HubSnapshot> {
        let now = Utc::now();
        let groups = self.resolve_groups(tailnet_available);

        let mut existing_ids: BTreeSet<String> = alerts.iter().map(|a| a.id.clone()).collect();

        // Synthesize module health alerts without duplicating caller-provided IDs.
        for m in &modules {
            match &m.health {
                SlotHealth::Healthy => {}
                SlotHealth::Degraded { reason } => {
                    let id = format!("module-degraded:{}", m.slot.as_str());
                    if existing_ids.insert(id.clone()) {
                        alerts.push(AlertBannerItem {
                            id,
                            severity: Severity::Warn,
                            source: format!("module:{}", m.slot.as_str()),
                            title: format!("Slot {} degraded", m.slot.as_str()),
                            detail: reason.clone(),
                            ts: now,
                        });
                    }
                }
                SlotHealth::Unhealthy { reason } => {
                    let id = format!("module-unhealthy:{}", m.slot.as_str());
                    if existing_ids.insert(id.clone()) {
                        alerts.push(AlertBannerItem {
                            id,
                            severity: Severity::Critical,
                            source: format!("module:{}", m.slot.as_str()),
                            title: format!("Slot {} unhealthy", m.slot.as_str()),
                            detail: reason.clone(),
                            ts: now,
                        });
                    }
                }
            }
        }

        if dropped_events > 0 {
            let id = "yang-pulse-drops".to_string();
            if existing_ids.insert(id.clone()) {
                alerts.push(AlertBannerItem {
                    id,
                    severity: Severity::Warn,
                    source: "kernel".to_string(),
                    title: "Telemetry pulse channel drops".to_string(),
                    detail: format!(
                        "{dropped_events} pulse event(s) dropped to keep Yang data plane non-blocking"
                    ),
                    ts: now,
                });
            }
        }

        // Compute overall severity from alerts and portal service health.
        let mut overall = Severity::Ok;
        for alert in &alerts {
            overall = max_severity(overall, alert.severity);
        }
        for group in &groups {
            for svc in &group.services {
                match svc.health {
                    HealthStatus::Unhealthy => overall = max_severity(overall, Severity::Critical),
                    HealthStatus::Degraded => overall = max_severity(overall, Severity::Warn),
                    HealthStatus::Healthy | HealthStatus::Unknown => {}
                }
            }
        }

        // Sort alerts highest-severity first, then newest first.
        alerts.sort_by(|a, b| {
            severity_rank(b.severity)
                .cmp(&severity_rank(a.severity))
                .then_with(|| b.ts.cmp(&a.ts))
        });

        Ok(HubSnapshot {
            version: CARDO_VERSION.to_string(),
            generated_at: now,
            overall,
            active_streams,
            dropped_events,
            alerts,
            groups,
            modules,
            update,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardo_core::config::PortalGroupConfig;
    use cardo_core::crypto::sha256_hex;
    use cardo_core::module::{SlotKind, SlotLifecycleState};

    fn test_manifest() -> ModuleManifest {
        ModuleManifest {
            id: "cardo.test.portal".to_string(),
            version: "0.1.0".to_string(),
            slot: SlotKind::Portal,
            sha256: sha256_hex(b"portal"),
            ed25519_sig: String::new(),
            capabilities: vec![Capability::ReadConfig, Capability::NetworkProbe],
            description: "test portal".to_string(),
            builtin: true,
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn selects_optimal_access_url_and_aggregates_hub_severity() {
        let cfg = PortalConfig {
            title: "Cardo Hub".to_string(),
            groups: vec![PortalGroupConfig {
                id: "core".to_string(),
                title: "Core".to_string(),
                services: vec![
                    PortalServiceConfig {
                        id: "svc-all".to_string(),
                        name: "All URLs".to_string(),
                        local_url: Some("http://127.0.0.1:14242".to_string()),
                        tailnet_url: Some("http://100.64.0.10:14242".to_string()),
                        public_url: Some("https://mem.cardo.example".to_string()),
                        health_url: None,
                        endpoint_id: Some("nmem".to_string()),
                        labels: BTreeMap::new(),
                    },
                    PortalServiceConfig {
                        id: "svc-pub".to_string(),
                        name: "Public Only".to_string(),
                        local_url: None,
                        tailnet_url: None,
                        public_url: Some("https://app.cardo.example".to_string()),
                        health_url: None,
                        endpoint_id: None,
                        labels: BTreeMap::new(),
                    },
                    PortalServiceConfig {
                        id: "svc-none".to_string(),
                        name: "Unconfigured".to_string(),
                        local_url: None,
                        tailnet_url: None,
                        public_url: None,
                        health_url: None,
                        endpoint_id: None,
                        labels: BTreeMap::new(),
                    },
                ],
            }],
        };

        let portal = DefaultPortal::new(test_manifest(), cfg);

        let with_ts = portal.resolve_groups(true);
        assert_eq!(
            with_ts[0].services[0].access_badge,
            PortalAccessBadge::TailnetDirect
        );
        assert_eq!(with_ts[0].services[0].url, "http://100.64.0.10:14242");
        assert_eq!(
            with_ts[0].services[0].fallback_url.as_deref(),
            Some("https://mem.cardo.example")
        );
        assert_eq!(
            with_ts[0].services[1].access_badge,
            PortalAccessBadge::CloudflarePublic
        );
        assert_eq!(
            with_ts[0].services[2].access_badge,
            PortalAccessBadge::Offline
        );

        let without_ts = portal.resolve_groups(false);
        assert_eq!(
            without_ts[0].services[0].access_badge,
            PortalAccessBadge::LocalLoopback
        );
        assert_eq!(without_ts[0].services[0].url, "http://127.0.0.1:14242");

        // Build snapshot with a degraded module + dropped events + offline service -> Critical
        let modules = vec![ModuleStatusView {
            slot: SlotKind::Mesh,
            module_id: "cardo.builtin.mesh".to_string(),
            version: CARDO_VERSION.to_string(),
            builtin: true,
            state: SlotLifecycleState::Active,
            health: SlotHealth::Degraded {
                reason: "tailscale offline".to_string(),
            },
            inflight: 0,
            capabilities: vec![Capability::ReadConfig],
            last_switched_at: None,
        }];
        let snap = portal
            .build_hub_snapshot(2, 5, Vec::new(), modules, UpdateStatusView::default(), true)
            .await
            .unwrap();
        assert_eq!(snap.overall, Severity::Critical);
        assert!(snap.alerts.iter().any(|a| a.id == "module-degraded:mesh"));
        assert!(snap.alerts.iter().any(|a| a.id == "yang-pulse-drops"));
    }
}
