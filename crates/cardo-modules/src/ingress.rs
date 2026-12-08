use anyhow::Result;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use cardo_core::config::{IngressConfig, normalize_route_path, path_matches_prefix};
use cardo_core::model::{HealthStatus, IngressRouteView};
use cardo_core::module::{
    Capability, CapabilityGuard, IngressSlot, ModuleManifest, SandboxGuard, SlotHealth,
};
use cardo_core::update::build_http_client;
use futures_util::future::join_all;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const PROBE_TIMEOUT_SECS: u64 = 2;
const MAX_CONCURRENT_PROBES: usize = 8;

pub struct DefaultIngress {
    manifest: ModuleManifest,
    guard: CapabilityGuard,
    routes: ArcSwap<Vec<IngressRouteView>>,
    http_client: Option<reqwest::Client>,
}

impl DefaultIngress {
    pub fn new(manifest: ModuleManifest, config: IngressConfig) -> Self {
        let guard = CapabilityGuard::from_manifest(&manifest);
        let initial_routes: Vec<IngressRouteView> = config
            .routes
            .iter()
            .map(|r| IngressRouteView {
                id: r.id.clone(),
                public_host: r.host.trim().to_ascii_lowercase(),
                path_prefix: normalize_route_path(&r.path_prefix),
                exposure: r.exposure,
                auth_mode: r.auth_mode.as_str().to_string(),
                target: r.target_url.clone(),
                health: HealthStatus::Unknown,
                latency_ms: None,
                track: r.track.clone(),
            })
            .collect();

        let http_client = build_http_client(
            &format!("cardo-ingress/{}", cardo_core::CARDO_VERSION),
            None,
            Duration::from_secs(PROBE_TIMEOUT_SECS),
            true,
            false,
        )
        .ok();

        Self {
            manifest,
            guard,
            routes: ArcSwap::from_pointee(initial_routes),
            http_client,
        }
    }
}

fn strip_host_port(raw_host: &str) -> String {
    let trimmed = raw_host.trim().to_ascii_lowercase();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return trimmed.get(..=end).unwrap_or(&trimmed).to_string();
        }
        return trimmed;
    }
    trimmed
        .split_once(':')
        .map(|(h, _)| h.to_string())
        .unwrap_or(trimmed)
}

async fn probe_route_health(
    client: &reqwest::Client,
    mut route: IngressRouteView,
) -> IngressRouteView {
    let valid_scheme = reqwest::Url::parse(&route.target)
        .is_ok_and(|url| matches!(url.scheme(), "http" | "https"));
    if !valid_scheme {
        route.health = HealthStatus::Unhealthy;
        route.latency_ms = Some(0);
        return route;
    }

    let start = Instant::now();
    match client.get(&route.target).send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            drop(resp);
            route.latency_ms = Some(start.elapsed().as_millis() as u64);
            route.health = if status < 500 {
                HealthStatus::Healthy
            } else {
                HealthStatus::Degraded
            };
        }
        Err(_) => {
            route.latency_ms = Some(start.elapsed().as_millis() as u64);
            route.health = HealthStatus::Unhealthy;
        }
    }
    route
}

#[async_trait]
impl IngressSlot for DefaultIngress {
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

    fn list_routes(&self) -> Vec<IngressRouteView> {
        let mut list = (**self.routes.load()).clone();
        list.sort_by(|a, b| {
            let a_pri = a.track != "primary";
            let b_pri = b.track != "primary";
            a_pri
                .cmp(&b_pri)
                .then_with(|| a.public_host.cmp(&b.public_host))
                .then_with(|| b.path_prefix.len().cmp(&a.path_prefix.len()))
                .then_with(|| a.id.cmp(&b.id))
        });
        list
    }

    fn resolve_route(&self, host: Option<&str>, path: &str) -> Option<IngressRouteView> {
        let norm_path = normalize_route_path(path);
        let target_host = host.map(strip_host_port).filter(|h| !h.is_empty());

        let routes = self.routes.load();
        routes
            .iter()
            .filter(|r| match &target_host {
                Some(h) => r.public_host.eq_ignore_ascii_case(h),
                None => true,
            })
            .filter(|r| path_matches_prefix(&norm_path, &r.path_prefix))
            .max_by(|a, b| {
                a.path_prefix
                    .len()
                    .cmp(&b.path_prefix.len())
                    .then_with(|| (a.track == "primary").cmp(&(b.track == "primary")))
                    .then_with(|| b.id.cmp(&a.id))
            })
            .cloned()
    }

    async fn reconcile_status(&self) -> Result<Vec<IngressRouteView>> {
        self.guard
            .check_capability(Capability::NetworkProbe)
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        let snapshot = self.list_routes();
        let Some(client) = self.http_client.as_ref() else {
            return Ok(snapshot);
        };

        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));
        let futs = snapshot.into_iter().map(|r| {
            let sem = Arc::clone(&semaphore);
            async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    let mut failed = r;
                    failed.health = HealthStatus::Unhealthy;
                    failed.latency_ms = Some(0);
                    return failed;
                };
                probe_route_health(client, r).await
            }
        });
        let updated = join_all(futs).await;

        self.routes.store(Arc::new(updated.clone()));
        Ok(updated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardo_core::config::{AuthSchemeRequirement, IngressRouteConfig};
    use cardo_core::crypto::sha256_hex;
    use cardo_core::model::ExposureKind;
    use cardo_core::module::SlotKind;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    fn test_manifest() -> ModuleManifest {
        ModuleManifest {
            id: "cardo.test.ingress".to_string(),
            version: "0.1.0".to_string(),
            slot: SlotKind::Ingress,
            sha256: sha256_hex(b"ingress"),
            ed25519_sig: String::new(),
            capabilities: vec![Capability::ReadConfig, Capability::NetworkProbe],
            description: "test ingress".to_string(),
            builtin: true,
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dual_track_longest_prefix_matching_and_health_reconcile() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });

        let cfg = IngressConfig {
            primary_domain: "cardo.example".to_string(),
            dual_track_domains: vec!["legacy.cardo.example".to_string()],
            cloudflare_account_id_ref: None,
            cloudflare_api_token_ref: None,
            routes: vec![
                IngressRouteConfig {
                    id: "root".to_string(),
                    host: "mem.cardo.example".to_string(),
                    path_prefix: "/".to_string(),
                    exposure: ExposureKind::CloudflarePublic,
                    auth_mode: AuthSchemeRequirement::AdminSession,
                    target_url: format!("http://{addr}/"),
                    endpoint_id: None,
                    track: "primary".to_string(),
                },
                IngressRouteConfig {
                    id: "mcp".to_string(),
                    host: "mem.cardo.example".to_string(),
                    path_prefix: "/mcp".to_string(),
                    exposure: ExposureKind::CloudflarePublic,
                    auth_mode: AuthSchemeRequirement::AmpJwt,
                    target_url: "http://127.0.0.1:1".to_string(),
                    endpoint_id: None,
                    track: "primary".to_string(),
                },
                IngressRouteConfig {
                    id: "mcp-nmem".to_string(),
                    host: "mem.cardo.example".to_string(),
                    path_prefix: "/mcp/nmem/ro".to_string(),
                    exposure: ExposureKind::CloudflarePublic,
                    auth_mode: AuthSchemeRequirement::AmpJwt,
                    target_url: "http://127.0.0.1:1".to_string(),
                    endpoint_id: None,
                    track: "primary".to_string(),
                },
                IngressRouteConfig {
                    id: "legacy-mcp".to_string(),
                    host: "legacy.cardo.example".to_string(),
                    path_prefix: "/mcp".to_string(),
                    exposure: ExposureKind::CloudflarePublic,
                    auth_mode: AuthSchemeRequirement::AmpJwt,
                    target_url: "http://127.0.0.1:1".to_string(),
                    endpoint_id: None,
                    track: "dual_track".to_string(),
                },
            ],
        };

        let ingress = DefaultIngress::new(test_manifest(), cfg);
        let listed = ingress.list_routes();
        assert_eq!(listed.iter().filter(|r| r.track == "primary").count(), 3);
        assert_eq!(listed.iter().filter(|r| r.track == "dual_track").count(), 1);

        let r1 = ingress
            .resolve_route(Some("MEM.CARDO.EXAMPLE:443"), "/mcp/nmem/ro/stream")
            .unwrap();
        assert_eq!(r1.id, "mcp-nmem");

        let r2 = ingress
            .resolve_route(Some("mem.cardo.example"), "/mcp2")
            .unwrap();
        assert_eq!(r2.id, "root");

        let r3 = ingress
            .resolve_route(Some("legacy.cardo.example"), "/mcp/ov")
            .unwrap();
        assert_eq!(r3.id, "legacy-mcp");
        assert_eq!(r3.track, "dual_track");

        let reconciled = ingress.reconcile_status().await.unwrap();
        let root_view = reconciled.iter().find(|r| r.id == "root").unwrap();
        assert_eq!(root_view.health, HealthStatus::Healthy);
        let dead_view = reconciled.iter().find(|r| r.id == "mcp").unwrap();
        assert_eq!(dead_view.health, HealthStatus::Unhealthy);

        let _ = srv.await;
    }

    #[test]
    fn resolve_route_handles_case_port_and_unknown_host_fail_closed() {
        let cfg = IngressConfig {
            routes: vec![IngressRouteConfig {
                id: "api-v1".to_string(),
                host: "api.cardo.example".to_string(),
                path_prefix: "/v1".to_string(),
                exposure: ExposureKind::CloudflarePublic,
                auth_mode: AuthSchemeRequirement::None,
                target_url: "http://127.0.0.1:18080".to_string(),
                endpoint_id: None,
                track: "primary".to_string(),
            }],
            ..IngressConfig::default()
        };
        let ingress = DefaultIngress::new(test_manifest(), cfg);

        let r = ingress
            .resolve_route(Some("API.CARDO.EXAMPLE:443"), "/v1/items")
            .unwrap();
        assert_eq!(r.id, "api-v1");

        assert!(
            ingress
                .resolve_route(Some("api.cardo.example"), "/v10/items")
                .is_none()
        );
        assert!(
            ingress
                .resolve_route(Some("evil.cardo.example"), "/v1/items")
                .is_none()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reconcile_status_rejects_non_http_schemes_fail_closed() {
        let cfg = IngressConfig {
            routes: vec![
                IngressRouteConfig {
                    id: "file-scheme".to_string(),
                    host: "files.cardo.example".to_string(),
                    path_prefix: "/file".to_string(),
                    exposure: ExposureKind::CloudflarePublic,
                    auth_mode: AuthSchemeRequirement::None,
                    target_url: "file:///etc/passwd".to_string(),
                    endpoint_id: None,
                    track: "primary".to_string(),
                },
                IngressRouteConfig {
                    id: "ftp-scheme".to_string(),
                    host: "files.cardo.example".to_string(),
                    path_prefix: "/ftp".to_string(),
                    exposure: ExposureKind::CloudflarePublic,
                    auth_mode: AuthSchemeRequirement::None,
                    target_url: "ftp://127.0.0.1/".to_string(),
                    endpoint_id: None,
                    track: "primary".to_string(),
                },
            ],
            ..IngressConfig::default()
        };

        let ingress = DefaultIngress::new(test_manifest(), cfg);
        let reconciled = ingress.reconcile_status().await.unwrap();

        let file_view = reconciled.iter().find(|r| r.id == "file-scheme").unwrap();
        assert_eq!(file_view.health, HealthStatus::Unhealthy);
        assert_eq!(file_view.latency_ms, Some(0));

        let ftp_view = reconciled.iter().find(|r| r.id == "ftp-scheme").unwrap();
        assert_eq!(ftp_view.health, HealthStatus::Unhealthy);
        assert_eq!(ftp_view.latency_ms, Some(0));
    }
}
