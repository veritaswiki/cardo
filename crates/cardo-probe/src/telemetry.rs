use cardo_core::exec::run_cmd;
use cardo_core::model::{DiskUsageView, ProbeHeartbeat, ServiceUnitStatus, Severity};
use cardo_core::telemetry::{
    CpuSample, compute_cpu_pcts, is_valid_unit_name, parse_df_all_mounts,
    parse_systemctl_list_units, read_cpu_cores, read_hostname, read_loadavg, read_meminfo,
    read_proc_stat_cpu, read_self_rss_kib, read_uptime_secs,
};
use chrono::Utc;

pub async fn collect_heartbeat(
    node_id: &str,
    role: &str,
    prev_cpu: &mut Option<CpuSample>,
    systemd_units: &[String],
) -> ProbeHeartbeat {
    let hostname = read_hostname(node_id);
    let cpu_cores = read_cpu_cores();
    let mem = read_meminfo();
    let (load_1m, _, _) = read_loadavg();
    let uptime_secs = read_uptime_secs();
    let rss_kib = read_self_rss_kib();

    let curr_cpu = read_proc_stat_cpu("cpu");
    let (cpu_user_pct, cpu_system_pct, cpu_steal_pct) = match (*prev_cpu, curr_cpu) {
        (Some(p), Some(c)) => {
            let (u, s, st, _) = compute_cpu_pcts(p, c);
            (u, s, st)
        }
        _ => (0.0, 0.0, 0.0),
    };
    *prev_cpu = curr_cpu;

    let (tailscale_ip, disks, services) = tokio::join!(
        collect_tailscale_ip(),
        collect_disks(),
        collect_services(systemd_units),
    );

    ProbeHeartbeat {
        node_id: node_id.to_string(),
        hostname,
        role: role.to_string(),
        tailscale_ip,
        cpu_cores,
        cpu_user_pct,
        cpu_system_pct,
        cpu_steal_pct,
        mem_used_mib: mem.mem_used_mib,
        mem_total_mib: mem.mem_total_mib,
        mem_avail_mib: mem.mem_available_mib,
        load_1m,
        uptime_secs,
        rss_kib,
        disks,
        services,
        timestamp: Utc::now(),
        workspace_id: None,
    }
}

async fn collect_tailscale_ip() -> Option<String> {
    let out = run_cmd("tailscale", &["ip", "-4"], None, 2).await.ok()?;
    if out.status_code != 0 {
        return None;
    }
    out.stdout
        .lines()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .map(String::from)
}

pub(crate) fn disks_from_df_output(stdout: &str) -> Vec<DiskUsageView> {
    parse_df_all_mounts(stdout)
        .into_iter()
        .map(|d| {
            let severity = if d.used_pct >= 90 {
                Severity::Critical
            } else if d.used_pct >= 80 {
                Severity::Warn
            } else {
                Severity::Ok
            };
            DiskUsageView {
                mount: d.mount,
                filesystem: d.filesystem,
                total_gib: d.total_gib,
                used_gib: d.used_gib,
                avail_gib: d.avail_gib,
                used_pct: d.used_pct,
                severity,
            }
        })
        .collect()
}

pub(crate) async fn collect_disks() -> Vec<DiskUsageView> {
    let Ok(out) = run_cmd("df", &["-PB1", "/"], None, 3).await else {
        return Vec::new();
    };
    if out.status_code != 0 {
        return Vec::new();
    }
    disks_from_df_output(&out.stdout)
}

pub(crate) async fn collect_services(allowlisted_units: &[String]) -> Vec<ServiceUnitStatus> {
    if !allowlisted_units.is_empty() {
        let mut results = Vec::new();
        for unit in allowlisted_units {
            if !is_valid_unit_name(unit) {
                continue;
            }
            let state = match run_cmd("systemctl", &["is-active", unit], None, 3).await {
                Ok(out) => {
                    let s = out.stdout.trim();
                    if s.is_empty() {
                        "unknown".to_string()
                    } else {
                        s.to_string()
                    }
                }
                Err(_) => "unknown".to_string(),
            };
            results.push(ServiceUnitStatus {
                name: unit.clone(),
                scope: "system".to_string(),
                active: state == "active",
                state,
                memory_mib: None,
                latency_ms: None,
            });
        }
        return results;
    }

    let Ok(out) = run_cmd(
        "systemctl",
        &[
            "list-units",
            "--type=service",
            "--state=running",
            "--no-pager",
            "--no-legend",
            "--plain",
        ],
        None,
        3,
    )
    .await
    else {
        return Vec::new();
    };
    if out.status_code != 0 {
        return Vec::new();
    }
    parse_systemctl_list_units(&out.stdout)
        .into_iter()
        .filter(|r| !cardo_core::telemetry::is_noise_service(&r.unit))
        .take(20)
        .map(|r| ServiceUnitStatus {
            name: r.unit,
            scope: "system".to_string(),
            active: r.active_state == "active",
            state: r.active_state,
            memory_mib: None,
            latency_ms: None,
        })
        .collect()
}
