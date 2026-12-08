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

fn sample_heartbeat(node_id: &str, timestamp: DateTime<Utc>) -> ProbeHeartbeat {
    ProbeHeartbeat {
        node_id: node_id.to_string(),
        hostname: format!("{node_id}-host"),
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
        timestamp,
        workspace_id: None,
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

#[test]
fn rejects_invalid_probe_node_ids_and_evicts_oldest_heartbeat_when_full() {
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
        nodes: Vec::new(),
    };
    let mesh = DefaultMesh::new(test_manifest(), cfg);
    let base = Utc::now();

    assert!(
        mesh.ingest_probe_heartbeat_at(sample_heartbeat("", base), base)
            .is_err()
    );
    assert!(
        mesh.ingest_probe_heartbeat_at(sample_heartbeat("   ", base), base)
            .is_err()
    );
    let overlong = "a".repeat(MAX_PROBE_NODE_ID_BYTES + 1);
    assert!(
        mesh.ingest_probe_heartbeat_at(sample_heartbeat(&overlong, base), base)
            .is_err()
    );
    for invalid in [
        "node\0id",
        "node\nid",
        "node\rid",
        "node\x1bid",
        "node-end\n",
    ] {
        assert!(
            mesh.ingest_probe_heartbeat_at(sample_heartbeat(invalid, base), base)
                .is_err()
        );
    }

    let exact_limit = "b".repeat(MAX_PROBE_NODE_ID_BYTES);
    mesh.ingest_probe_heartbeat_at(
        sample_heartbeat(&exact_limit, base + ChronoDuration::seconds(1000)),
        base + ChronoDuration::seconds(1000),
    )
    .unwrap();

    mesh.ingest_probe_heartbeat_at(sample_heartbeat("oldest-b", base), base)
        .unwrap();
    mesh.ingest_probe_heartbeat_at(sample_heartbeat("oldest-a", base), base)
        .unwrap();

    for i in 3..MAX_TRACKED_PROBE_HEARTBEATS {
        let id = format!("node-{i:04}");
        let ts = base + ChronoDuration::seconds(i as i64);
        mesh.ingest_probe_heartbeat_at(sample_heartbeat(&id, ts), ts)
            .unwrap();
    }

    {
        let store = mesh.heartbeats.read().unwrap();
        assert_eq!(store.len(), MAX_TRACKED_PROBE_HEARTBEATS);
        assert!(store.contains_key("oldest-a"));
        assert!(store.contains_key("oldest-b"));
    }

    let refreshed_ts = base + ChronoDuration::seconds(2000);
    mesh.ingest_probe_heartbeat_at(sample_heartbeat("node-0005", refreshed_ts), refreshed_ts)
        .unwrap();
    {
        let store = mesh.heartbeats.read().unwrap();
        assert_eq!(store.len(), MAX_TRACKED_PROBE_HEARTBEATS);
        assert!(store.contains_key("oldest-a"));
        assert!(store.contains_key("oldest-b"));
        assert_eq!(store.get("node-0005").unwrap().received_at, refreshed_ts);
    }

    let new_ts = base + ChronoDuration::seconds(3000);
    mesh.ingest_probe_heartbeat_at(sample_heartbeat("node-new-1", new_ts), new_ts)
        .unwrap();
    {
        let store = mesh.heartbeats.read().unwrap();
        assert_eq!(store.len(), MAX_TRACKED_PROBE_HEARTBEATS);
        assert!(!store.contains_key("oldest-a"));
        assert!(store.contains_key("oldest-b"));
        assert!(store.contains_key("node-new-1"));
    }

    let new_ts_2 = base + ChronoDuration::seconds(3001);
    mesh.ingest_probe_heartbeat_at(sample_heartbeat("node-new-2", new_ts_2), new_ts_2)
        .unwrap();
    {
        let store = mesh.heartbeats.read().unwrap();
        assert_eq!(store.len(), MAX_TRACKED_PROBE_HEARTBEATS);
        assert!(!store.contains_key("oldest-b"));
        assert!(store.contains_key("node-new-2"));
    }
}

#[test]
fn bounds_and_deterministically_sorts_tailscale_peers_and_exposures() {
    let mut peer_map = serde_json::Map::new();
    for i in 0..(MAX_TAILSCALE_PEERS + 32) {
        let online = i < 10;
        peer_map.insert(
            format!("peer-{i:04}"),
            serde_json::json!({
                "HostName": format!("host-{:04}", (MAX_TAILSCALE_PEERS + 32) - i),
                "TailscaleIPs": [format!("100.64.{}.{}", (i / 250) + 1, (i % 250) + 1)],
                "Online": online,
                "Active": online,
                "Relay": ""
            }),
        );
    }
    let status_json = serde_json::json!({
        "BackendState": "Running",
        "Self": { "TailscaleIPs": ["100.64.0.10"] },
        "Peer": peer_map
    });
    let (online, self_ip, peers) = parse_tailscale_status(&status_json);
    assert!(online);
    assert_eq!(self_ip.as_deref(), Some("100.64.0.10"));
    assert_eq!(peers.len(), MAX_TAILSCALE_PEERS);
    assert!(peers.iter().take(10).all(|p| p.online));
    assert!(peers.iter().skip(10).all(|p| !p.online));
    for pair in peers.windows(2) {
        let ord = pair[1]
            .online
            .cmp(&pair[0].online)
            .then_with(|| pair[0].hostname.cmp(&pair[1].hostname))
            .then_with(|| pair[0].tailscale_ip.cmp(&pair[1].tailscale_ip));
        assert!(ord != std::cmp::Ordering::Greater);
    }

    let mut web_map = serde_json::Map::new();
    web_map.insert(
        "zeta.example.ts.net:443".to_string(),
        serde_json::json!({ "Handlers": { "/": { "Proxy": "http://127.0.0.1:18082" } } }),
    );
    web_map.insert(
        "alpha.example.ts.net:443".to_string(),
        serde_json::json!({ "Handlers": { "/": { "Proxy": "http://127.0.0.1:18081" } } }),
    );
    for i in 0..(MAX_TAILSCALE_EXPOSURES + 24) {
        let port = 10000 + (i as u16);
        web_map.insert(
            format!("svc-{i:04}.example.ts.net:{port}"),
            serde_json::json!({
                "Handlers": { "/": { "Proxy": format!("http://127.0.0.1:{port}") } }
            }),
        );
    }
    let serve_json = serde_json::json!({
        "Web": web_map,
        "AllowFunnel": {}
    });
    let exposures = parse_tailscale_serve_exposures(&serve_json);
    assert_eq!(exposures.len(), MAX_TAILSCALE_EXPOSURES);
    assert_eq!(exposures[0].port, 443);
    assert_eq!(
        exposures[0].dns_name.as_deref(),
        Some("alpha.example.ts.net")
    );
    assert_eq!(exposures[1].port, 443);
    assert_eq!(
        exposures[1].dns_name.as_deref(),
        Some("zeta.example.ts.net")
    );
    for pair in exposures.windows(2) {
        let ord = pair[0]
            .port
            .cmp(&pair[1].port)
            .then_with(|| pair[0].dns_name.cmp(&pair[1].dns_name))
            .then_with(|| pair[0].target.cmp(&pair[1].target));
        assert!(ord != std::cmp::Ordering::Greater);
    }
}
