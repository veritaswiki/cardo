use super::*;
use cardo_core::model::{
    DiskUsageView, NodeSource, NodeStatus, ServiceUnitStatus, UpdateStatusView,
};
use serde_json::{Value, json};

fn fixed_ts() -> DateTime<Utc> {
    DateTime::<Utc>::UNIX_EPOCH
}

fn make_disk(mount: &str, used_pct: u8, severity: Severity) -> DiskUsageView {
    DiskUsageView {
        mount: mount.to_string(),
        filesystem: "ext4".to_string(),
        total_gib: 100.0,
        used_gib: f64::from(used_pct),
        avail_gib: f64::from(100u8.saturating_sub(used_pct)),
        used_pct,
        severity,
    }
}

fn make_service(name: &str, active: bool) -> ServiceUnitStatus {
    ServiceUnitStatus {
        name: name.to_string(),
        scope: "system".to_string(),
        active,
        state: if active { "active" } else { "failed" }.to_string(),
        memory_mib: Some(32.0),
        latency_ms: Some(2),
    }
}

fn make_node(
    id: &str,
    role: &str,
    reachable: bool,
    disks: Vec<DiskUsageView>,
    services: Vec<ServiceUnitStatus>,
) -> NodeStatus {
    NodeStatus {
        id: id.to_string(),
        display_name: id.to_string(),
        role: role.to_string(),
        source: NodeSource::Local,
        tailscale_ip: None,
        tailscale_relay: None,
        reachable,
        rtt_ms: Some(1.0),
        cpu_cores: Some(4),
        cpu_user_pct: Some(12.5),
        cpu_system_pct: Some(2.5),
        cpu_steal_pct: Some(0.5),
        mem_used_mib: Some(1024),
        mem_total_mib: Some(4096),
        load_1m: Some(0.4),
        uptime_secs: Some(3600),
        rss_kib: Some(16384),
        disks,
        services,
        last_seen: fixed_ts(),
        error: None,
    }
}

fn make_hub(overall: Severity, alerts: Vec<AlertBannerItem>) -> HubSnapshot {
    HubSnapshot {
        version: "0.3.0".to_string(),
        generated_at: fixed_ts(),
        overall,
        active_streams: 0,
        dropped_events: 0,
        alerts,
        groups: Vec::new(),
        modules: Vec::new(),
        update: UpdateStatusView::default(),
        workspace_id: None,
    }
}

fn make_net(nodes: Vec<NodeStatus>) -> NetworkSnapshot {
    NetworkSnapshot {
        generated_at: fixed_ts(),
        tailscale_online: false,
        tailscale_self_ip: None,
        nodes,
        ingress_routes: Vec::new(),
        tailscale_exposures: Vec::new(),
        workspace_id: None,
    }
}

fn make_heartbeat(
    node_id: &str,
    role: &str,
    disks: Vec<DiskUsageView>,
    services: Vec<ServiceUnitStatus>,
) -> ProbeHeartbeat {
    ProbeHeartbeat {
        node_id: node_id.to_string(),
        hostname: node_id.to_string(),
        role: role.to_string(),
        tailscale_ip: None,
        cpu_cores: 4,
        cpu_user_pct: 25.0,
        cpu_system_pct: 5.0,
        cpu_steal_pct: 1.0,
        mem_used_mib: 2048,
        mem_total_mib: 8192,
        mem_avail_mib: 6144,
        load_1m: 0.7,
        uptime_secs: 7200,
        rss_kib: Some(20480),
        disks,
        services,
        timestamp: fixed_ts(),
        workspace_id: None,
    }
}

fn make_alert(
    id: &str,
    severity: Severity,
    source: &str,
    title: &str,
    detail: &str,
) -> AlertBannerItem {
    AlertBannerItem {
        id: id.to_string(),
        severity,
        source: source.to_string(),
        title: title.to_string(),
        detail: detail.to_string(),
        ts: fixed_ts(),
    }
}

fn summary_fixture(
    reachable: bool,
    disk_severity: Severity,
    active: usize,
    total: usize,
) -> YinNodeHealthSummary {
    YinNodeHealthSummary {
        node_id: "node-a".to_string(),
        role: "worker".to_string(),
        reachable,
        cpu_user_pct: Some(10.0),
        cpu_steal_pct: Some(0.0),
        mem_used_mib: Some(512),
        mem_total_mib: Some(2048),
        disk_max_used_pct: Some(40),
        disk_severity,
        active_services: active,
        total_services: total,
        last_seen: fixed_ts(),
    }
}

#[test]
fn initial_defaults_and_rss_preserved() {
    let with_rss = YinHealthProjection::initial(Some(65_536));
    assert_eq!(with_rss.status, "initializing");
    assert_eq!(with_rss.overall, Severity::Unknown);
    assert!(!with_rss.initialized);
    assert_eq!(with_rss.snapshot_seq, 0);
    assert_eq!(with_rss.node_count, 0);
    assert_eq!(with_rss.reachable_nodes, 0);
    assert_eq!(with_rss.unhealthy_nodes, 0);
    assert_eq!(with_rss.active_streams, 0);
    assert_eq!(with_rss.dropped_events, 0);
    assert_eq!(with_rss.rss_kib, Some(65_536));
    assert!(with_rss.nodes.is_empty());
    assert!(with_rss.alerts.is_empty());

    let without_rss = YinHealthProjection::initial(None);
    assert_eq!(without_rss.rss_kib, None);
}

#[test]
fn node_is_unhealthy_invariants() {
    assert!(!summary_fixture(true, Severity::Ok, 2, 2).is_unhealthy());
    assert!(!summary_fixture(true, Severity::Unknown, 0, 0).is_unhealthy());
    assert!(summary_fixture(false, Severity::Ok, 2, 2).is_unhealthy());
    assert!(summary_fixture(true, Severity::Warn, 2, 2).is_unhealthy());
    assert!(summary_fixture(true, Severity::Critical, 2, 2).is_unhealthy());
    assert!(summary_fixture(true, Severity::Ok, 1, 2).is_unhealthy());
}

#[test]
fn from_snapshots_sorts_counts_health_and_maps_unknown_to_ok() {
    let net = make_net(vec![
        make_node(
            "zeta",
            "edge",
            true,
            vec![make_disk("/", 96, Severity::Critical)],
            vec![make_service("agent", true)],
        ),
        make_node(
            "alpha",
            "core",
            true,
            vec![make_disk("/", 30, Severity::Ok)],
            vec![make_service("agent", true), make_service("sync", true)],
        ),
        make_node(
            "mid-warn",
            "worker",
            true,
            vec![
                make_disk("/", 20, Severity::Ok),
                make_disk("/var", 84, Severity::Warn),
            ],
            vec![make_service("agent", true)],
        ),
        make_node(
            "beta-down",
            "worker",
            false,
            vec![make_disk("/", 15, Severity::Ok)],
            vec![make_service("agent", true)],
        ),
        make_node(
            "gamma-svc",
            "worker",
            true,
            vec![make_disk("/", 25, Severity::Ok)],
            vec![make_service("agent", true), make_service("db", false)],
        ),
    ]);
    let hub = make_hub(Severity::Unknown, Vec::new());

    let proj = YinHealthProjection::from_snapshots(7, &hub, &net, 3, 2, Some(1024));
    assert!(proj.initialized);
    assert_eq!(proj.snapshot_seq, 7);
    assert_eq!(proj.overall, Severity::Unknown);
    assert_eq!(proj.status, "ok");
    assert_eq!(proj.active_streams, 3);
    assert_eq!(proj.dropped_events, 2);
    assert_eq!(proj.rss_kib, Some(1024));
    assert_eq!(proj.node_count, 5);
    assert_eq!(proj.reachable_nodes, 4);
    assert_eq!(proj.unhealthy_nodes, 4);

    let ids: Vec<&str> = proj.nodes.iter().map(|n| n.node_id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["alpha", "beta-down", "gamma-svc", "mid-warn", "zeta"]
    );

    let Some(mid) = proj.nodes.iter().find(|n| n.node_id == "mid-warn") else {
        panic!("expected mid-warn node");
    };
    assert_eq!(mid.disk_max_used_pct, Some(84));
    assert_eq!(mid.disk_severity, Severity::Warn);
}

#[test]
fn from_snapshots_caps_nodes_and_alerts_at_limits() {
    let nodes: Vec<NodeStatus> = (0..(MAX_YIN_PROJECTION_NODES + 20))
        .map(|i| {
            make_node(
                &format!("node-{i:03}"),
                "worker",
                true,
                Vec::new(),
                Vec::new(),
            )
        })
        .collect();
    let alerts: Vec<AlertBannerItem> = (0..(MAX_YIN_PROJECTION_ALERTS + 15))
        .map(|i| {
            make_alert(
                &format!("a-{i:03}"),
                Severity::Warn,
                "hub",
                "title",
                "detail",
            )
        })
        .collect();
    let proj = YinHealthProjection::from_snapshots(
        1,
        &make_hub(Severity::Warn, alerts),
        &make_net(nodes),
        1,
        0,
        None,
    );

    assert_eq!(proj.nodes.len(), MAX_YIN_PROJECTION_NODES);
    assert_eq!(proj.node_count, MAX_YIN_PROJECTION_NODES);
    assert_eq!(proj.alerts.len(), MAX_YIN_PROJECTION_ALERTS);
}

#[test]
fn from_snapshots_applies_scrub_text_to_node_and_alert_fields() {
    let raw_node_id = format!("node-1 Bearer {}", "synthetic-bearer-val-123456");
    let raw_role = format!("role {}={}", "password", "synthetic-val");
    let raw_alert_id = format!("alert-1 {}={}", "token", "synthetic-tok-123456");
    let raw_source = format!("src Authorization: Bearer {}", "synthetic-auth-987654");
    let raw_title = format!("title {}={}", "api_key", "synthetic-key-999");
    let raw_detail = format!("detail {}{}", "cardo_pat_", "synthetic1234567890");

    let net = make_net(vec![make_node(
        &raw_node_id,
        &raw_role,
        true,
        Vec::new(),
        Vec::new(),
    )]);
    let hub = make_hub(
        Severity::Warn,
        vec![make_alert(
            &raw_alert_id,
            Severity::Warn,
            &raw_source,
            &raw_title,
            &raw_detail,
        )],
    );

    let proj = YinHealthProjection::from_snapshots(2, &hub, &net, 0, 0, None);
    let Some(node) = proj.nodes.first() else {
        panic!("expected scrubbed node");
    };
    let Some(alert) = proj.alerts.first() else {
        panic!("expected scrubbed alert");
    };

    assert_eq!(node.node_id, scrub_text(&raw_node_id));
    assert_eq!(node.role, scrub_text(&raw_role));
    assert_eq!(alert.id, scrub_text(&raw_alert_id));
    assert_eq!(alert.source, scrub_text(&raw_source));
    assert_eq!(alert.title, scrub_text(&raw_title));
    assert_eq!(alert.detail, scrub_text(&raw_detail));
}

#[test]
fn with_ingested_heartbeat_from_initial_initializes_from_ok_baseline() {
    let init = YinHealthProjection::initial(Some(500));
    let hb = make_heartbeat(
        "node-01",
        "primary",
        vec![make_disk("/", 35, Severity::Ok)],
        vec![make_service("cardo", true)],
    );

    let next = init.with_ingested_heartbeat(1, &hb, 2, 0, Some(600));
    assert!(next.initialized);
    assert_eq!(next.overall, Severity::Ok);
    assert_eq!(next.status, "ok");
    assert_eq!(next.snapshot_seq, 1);
    assert_eq!(next.node_count, 1);
    assert_eq!(next.reachable_nodes, 1);
    assert_eq!(next.unhealthy_nodes, 0);
    assert_eq!(next.rss_kib, Some(600));
}

#[test]
fn with_ingested_heartbeat_updates_existing_and_bounds_new_at_capacity() {
    let full_nodes: Vec<NodeStatus> = (0..MAX_YIN_PROJECTION_NODES)
        .map(|i| {
            make_node(
                &format!("node-{i:03}"),
                "worker",
                true,
                Vec::new(),
                Vec::new(),
            )
        })
        .collect();
    let full = YinHealthProjection::from_snapshots(
        10,
        &make_hub(Severity::Ok, Vec::new()),
        &make_net(full_nodes),
        1,
        0,
        None,
    );
    assert_eq!(full.nodes.len(), MAX_YIN_PROJECTION_NODES);

    let update_hb = make_heartbeat(
        "node-042",
        "updated-role",
        vec![make_disk("/", 77, Severity::Ok)],
        vec![make_service("svc", true)],
    );
    let updated = full.with_ingested_heartbeat(11, &update_hb, 1, 0, None);
    assert_eq!(updated.nodes.len(), MAX_YIN_PROJECTION_NODES);
    let Some(target) = updated.nodes.iter().find(|n| n.node_id == "node-042") else {
        panic!("expected updated node-042");
    };
    assert_eq!(target.role, "updated-role");
    assert_eq!(target.disk_max_used_pct, Some(77));

    let overflow_hb = make_heartbeat("node-999", "extra", Vec::new(), Vec::new());
    let bounded = updated.with_ingested_heartbeat(12, &overflow_hb, 1, 0, None);
    assert_eq!(bounded.nodes.len(), MAX_YIN_PROJECTION_NODES);
    assert!(bounded.nodes.iter().all(|n| n.node_id != "node-999"));
}

#[test]
fn with_ingested_heartbeat_escalates_severity_on_disk_or_service_faults() {
    let init = YinHealthProjection::initial(None);
    let degraded_svc = make_heartbeat(
        "node-a",
        "worker",
        vec![make_disk("/", 20, Severity::Ok)],
        vec![make_service("agent", true), make_service("db", false)],
    );
    let warned = init.with_ingested_heartbeat(1, &degraded_svc, 1, 0, None);
    assert_eq!(warned.overall, Severity::Warn);
    assert_eq!(warned.status, "warn");
    assert_eq!(warned.unhealthy_nodes, 1);

    let crit_disk = make_heartbeat(
        "node-b",
        "worker",
        vec![make_disk("/", 98, Severity::Critical)],
        vec![make_service("agent", true)],
    );
    let crit = warned.with_ingested_heartbeat(2, &crit_disk, 1, 0, None);
    assert_eq!(crit.overall, Severity::Critical);
    assert_eq!(crit.status, "critical");
    assert_eq!(crit.unhealthy_nodes, 2);
}

#[test]
fn serde_roundtrip_defaults_omitted_nodes_and_alerts() {
    let raw: Value = json!({
        "status": "ok",
        "overall": "ok",
        "generated_at": fixed_ts(),
        "snapshot_seq": 42,
        "initialized": true,
        "node_count": 0,
        "reachable_nodes": 0,
        "unhealthy_nodes": 0,
        "active_streams": 1,
        "dropped_events": 0,
        "rss_kib": 4096
    });
    let parsed: YinHealthProjection = match serde_json::from_value(raw) {
        Ok(val) => val,
        Err(err) => panic!("failed to deserialize projection: {err}"),
    };
    assert_eq!(parsed.snapshot_seq, 42);
    assert!(parsed.nodes.is_empty());
    assert!(parsed.alerts.is_empty());

    let encoded = match serde_json::to_string(&parsed) {
        Ok(s) => s,
        Err(err) => panic!("failed to serialize projection: {err}"),
    };
    let roundtrip: YinHealthProjection = match serde_json::from_str(&encoded) {
        Ok(val) => val,
        Err(err) => panic!("failed to roundtrip projection: {err}"),
    };
    assert_eq!(roundtrip, parsed);
}
