use super::*;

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
