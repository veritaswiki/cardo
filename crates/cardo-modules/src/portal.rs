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
use cardo_core::redact::redact_text;
use chrono::Utc;
use std::collections::BTreeSet;
use url::Url;

pub const MAX_HUB_ALERTS: usize = 128;

pub struct DefaultPortal {
    manifest: ModuleManifest,
    guard: CapabilityGuard,
    config: PortalConfig,
}

impl DefaultPortal {
    pub fn new(manifest: ModuleManifest, config: PortalConfig) -> Self {
        let guard = CapabilityGuard::from_manifest(&manifest);
        Self {
            manifest,
            guard,
            config,
        }
    }
}

fn sanitize_portal_url(raw: Option<&str>) -> Option<&str> {
    let raw = raw?;
    if raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return None;
    }
    Some(trimmed)
}

pub fn select_optimal_access(
    svc: &PortalServiceConfig,
    tailnet_available: bool,
) -> (String, Option<String>, PortalAccessBadge) {
    let local = sanitize_portal_url(svc.local_url.as_deref());
    let tailnet = sanitize_portal_url(svc.tailnet_url.as_deref());
    let public = sanitize_portal_url(svc.public_url.as_deref());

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
                        let (health, latency_ms, issue_badge) =
                            if access_badge == PortalAccessBadge::Offline {
                                (
                                    HealthStatus::Unhealthy,
                                    None,
                                    Some("no endpoint URL configured".to_string()),
                                )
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

        for m in &modules {
            let (kind_tag, severity, reason) = match &m.health {
                SlotHealth::Healthy => continue,
                SlotHealth::Degraded { reason } => ("degraded", Severity::Warn, reason),
                SlotHealth::Unhealthy { reason } => ("unhealthy", Severity::Critical, reason),
            };
            let id = format!("module-{kind_tag}:{}", m.slot.as_str());
            if existing_ids.insert(id.clone()) {
                alerts.push(AlertBannerItem {
                    id,
                    severity,
                    source: format!("module:{}", m.slot.as_str()),
                    title: format!("Slot {} {kind_tag}", m.slot.as_str()),
                    detail: redact_text(reason),
                    ts: now,
                });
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

        let mut overall = Severity::Ok;
        for alert in &alerts {
            overall = Severity::max_severity(overall, alert.severity);
        }
        for group in &groups {
            for svc in &group.services {
                match svc.health {
                    HealthStatus::Unhealthy => {
                        overall = Severity::max_severity(overall, Severity::Critical);
                    }
                    HealthStatus::Degraded => {
                        overall = Severity::max_severity(overall, Severity::Warn);
                    }
                    HealthStatus::Healthy | HealthStatus::Unknown => {}
                }
            }
        }

        alerts.sort_by(|a, b| {
            b.severity
                .rank()
                .cmp(&a.severity.rank())
                .then_with(|| b.ts.cmp(&a.ts))
        });
        alerts.truncate(MAX_HUB_ALERTS);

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
            workspace_id: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardo_core::config::PortalGroupConfig;
    use cardo_core::crypto::sha256_hex;
    use cardo_core::module::{SlotKind, SlotLifecycleState};
    use std::collections::BTreeMap;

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
                        local_url: Some("http://127.0.0.1:8080".to_string()),
                        tailnet_url: Some("http://198.51.100.10:8080".to_string()),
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
        assert_eq!(with_ts[0].services[0].url, "http://198.51.100.10:8080");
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
        assert_eq!(without_ts[0].services[0].url, "http://127.0.0.1:8080");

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

    #[tokio::test(flavor = "current_thread")]
    async fn rejects_unsafe_portal_urls_and_bounds_hub_alerts() {
        let unsafe_svc = PortalServiceConfig {
            id: "svc-bad".to_string(),
            name: "Unsafe".to_string(),
            local_url: Some("javascript:alert(1)".to_string()),
            tailnet_url: Some("file:///etc/passwd".to_string()),
            public_url: Some("https://ok.cardo.example\r\nX-Injected: 1".to_string()),
            health_url: None,
            endpoint_id: None,
            labels: BTreeMap::new(),
        };
        assert_eq!(
            select_optimal_access(&unsafe_svc, true),
            (String::new(), None, PortalAccessBadge::Offline)
        );
        assert_eq!(
            select_optimal_access(&unsafe_svc, false),
            (String::new(), None, PortalAccessBadge::Offline)
        );

        let mixed_svc = PortalServiceConfig {
            id: "svc-mixed".to_string(),
            name: "Mixed".to_string(),
            local_url: Some("javascript:void(0)".to_string()),
            tailnet_url: Some("file:///etc/hosts".to_string()),
            public_url: Some("https://safe.cardo.example".to_string()),
            health_url: None,
            endpoint_id: None,
            labels: BTreeMap::new(),
        };
        assert_eq!(
            select_optimal_access(&mixed_svc, true),
            (
                "https://safe.cardo.example".to_string(),
                None,
                PortalAccessBadge::CloudflarePublic
            )
        );

        let portal = DefaultPortal::new(test_manifest(), PortalConfig::default());
        let now = Utc::now();
        let mut alerts: Vec<AlertBannerItem> = (0..(MAX_HUB_ALERTS + 40))
            .map(|idx| AlertBannerItem {
                id: format!("warn-{idx}"),
                severity: Severity::Warn,
                source: "test".to_string(),
                title: format!("Warn {idx}"),
                detail: "detail".to_string(),
                ts: now,
            })
            .collect();
        alerts.push(AlertBannerItem {
            id: "crit-top".to_string(),
            severity: Severity::Critical,
            source: "test".to_string(),
            title: "Critical".to_string(),
            detail: "critical".to_string(),
            ts: now,
        });
        let snap = portal
            .build_hub_snapshot(0, 0, alerts, Vec::new(), UpdateStatusView::default(), true)
            .await
            .unwrap();
        assert_eq!(snap.overall, Severity::Critical);
        assert_eq!(snap.alerts.len(), MAX_HUB_ALERTS);
        assert_eq!(snap.alerts[0].id, "crit-top");
    }
}
