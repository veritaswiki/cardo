//! Linux host telemetry parsers (`/proc/stat` CPU & steal%, `/proc/meminfo`,
//! `/proc/self/status` VmRSS KiB, `df -PB1`, and `systemctl` unit status).

use serde::{Deserialize, Serialize};
use std::path::Path;

pub const BYTES_PER_MIB: f64 = 1_048_576.0;
pub const BYTES_PER_GIB: f64 = 1_073_741_824.0;
pub const MAX_REPORTED_SERVICES: usize = 20;

/// OS / cloud-agent daemon prefixes filtered out when summarizing business workloads.
pub const SYSTEM_NOISE_UNIT_PREFIXES: &[&str] = &[
    "systemd-",
    "dbus",
    "ssh",
    "cron",
    "rsyslog",
    "getty",
    "serial-getty",
    "user@",
    "polkit",
    "networkd",
    "resolved",
    "snapd",
    "unattended",
    "irqbalance",
    "acpid",
    "atd",
    "cloud-",
    "chrony",
    "ntp",
    "ufw",
    "fail2ban",
    "apparmor",
    "auditd",
    "multipathd",
    "qemu-guest",
    "containerd",
    "docker",
    "tailscaled",
    "tat_agent",
    "qcloud",
    "barad",
    "sgagent",
    "ydservice",
    "hostguard",
    "volc",
    "fwupd",
    "upower",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuSample {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl CpuSample {
    pub fn total(self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemSummary {
    pub mem_total_mib: u64,
    pub mem_available_mib: u64,
    pub mem_used_mib: u64,
    pub swap_total_mib: u64,
    pub swap_used_mib: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DfStat {
    pub filesystem: String,
    pub mount: String,
    pub total_gib: f64,
    pub used_gib: f64,
    pub avail_gib: f64,
    pub used_pct: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SystemctlUnitRow {
    pub unit: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub description: String,
}

pub fn round1(v: f64) -> f64 {
    if v.is_finite() {
        (v * 10.0).round() / 10.0
    } else {
        0.0
    }
}

pub fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    if days > 0 {
        format!("{days}d {hours}h")
    } else {
        let mins = (secs % 3_600) / 60;
        format!("{hours}h {mins}m")
    }
}

pub fn parse_hostname_or(raw: Option<&str>, fallback: &str) -> String {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
        .to_string()
}

pub fn read_hostname(fallback: &str) -> String {
    let raw = std::fs::read_to_string("/etc/hostname").ok();
    parse_hostname_or(raw.as_deref(), fallback)
}

pub fn read_cpu_cores() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

/// Parses Linux `/proc/meminfo` into MiB usage counters.
pub fn parse_meminfo(raw: &str) -> MemSummary {
    let mut mem_total_kb = 0u64;
    let mut mem_avail_kb = None::<u64>;
    let mut mem_free_kb = 0u64;
    let mut buffers_kb = 0u64;
    let mut cached_kb = 0u64;
    let mut swap_total_kb = 0u64;
    let mut swap_free_kb = 0u64;

    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let val = parts
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        match key {
            "MemTotal:" => mem_total_kb = val,
            "MemAvailable:" => mem_avail_kb = Some(val),
            "MemFree:" => mem_free_kb = val,
            "Buffers:" => buffers_kb = val,
            "Cached:" => cached_kb = val,
            "SwapTotal:" => swap_total_kb = val,
            "SwapFree:" => swap_free_kb = val,
            _ => {}
        }
    }

    let effective_avail_kb = mem_avail_kb
        .unwrap_or_else(|| {
            mem_free_kb
                .saturating_add(buffers_kb)
                .saturating_add(cached_kb)
        })
        .min(mem_total_kb);

    let mem_total_mib = mem_total_kb / 1024;
    let mem_available_mib = effective_avail_kb / 1024;
    let mem_used_mib = mem_total_mib.saturating_sub(mem_available_mib);
    let swap_total_mib = swap_total_kb / 1024;
    let swap_free_mib = swap_free_kb / 1024;
    let swap_used_mib = swap_total_mib.saturating_sub(swap_free_mib);

    MemSummary {
        mem_total_mib,
        mem_available_mib,
        mem_used_mib,
        swap_total_mib,
        swap_used_mib,
    }
}

pub fn read_meminfo() -> MemSummary {
    let raw = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    parse_meminfo(&raw)
}

/// Parses `VmRSS:` in KiB from Linux `/proc/self/status`.
pub fn parse_proc_self_rss_kib(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

/// Reads the current process resident set size (RSS) in KiB on Linux.
pub fn read_self_rss_kib() -> Option<u64> {
    let raw = std::fs::read_to_string(Path::new("/proc/self/status")).ok()?;
    parse_proc_self_rss_kib(&raw)
}

pub fn parse_loadavg(raw: &str) -> (f64, f64, f64) {
    let mut it = raw.split_whitespace();
    let parse_next = |iter: &mut std::str::SplitWhitespace<'_>| -> f64 {
        iter.next()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| v.is_finite())
            .unwrap_or(0.0)
    };
    (
        parse_next(&mut it),
        parse_next(&mut it),
        parse_next(&mut it),
    )
}

pub fn read_loadavg() -> (f64, f64, f64) {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|s| parse_loadavg(&s))
        .unwrap_or((0.0, 0.0, 0.0))
}

pub fn parse_uptime_secs(raw: &str) -> u64 {
    raw.split_whitespace()
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|f| f as u64)
        .unwrap_or(0)
}

pub fn read_uptime_secs() -> u64 {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .map(|s| parse_uptime_secs(&s))
        .unwrap_or(0)
}

pub fn parse_proc_stat_cpu(raw: &str, prefix: &str) -> Option<CpuSample> {
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(label) = parts.next() else {
            continue;
        };
        if label == prefix {
            let nums: Vec<u64> = parts.filter_map(|p| p.parse().ok()).collect();
            if nums.len() >= 8 {
                return Some(CpuSample {
                    user: nums[0],
                    nice: nums[1],
                    system: nums[2],
                    idle: nums[3],
                    iowait: nums[4],
                    irq: nums[5],
                    softirq: nums[6],
                    steal: nums[7],
                });
            }
        }
    }
    None
}

pub fn read_proc_stat_cpu(prefix: &str) -> Option<CpuSample> {
    let raw = std::fs::read_to_string("/proc/stat").ok()?;
    parse_proc_stat_cpu(&raw, prefix)
}

/// Computes `(user_pct, system_pct, steal_pct, idle_pct)` rounded to 0.1%.
pub fn compute_cpu_pcts(prev: CpuSample, curr: CpuSample) -> (f64, f64, f64, f64) {
    let d_total = curr.total().saturating_sub(prev.total());
    if d_total == 0 {
        return (0.0, 0.0, 0.0, 100.0);
    }
    let dt = d_total as f64;
    let user = ((curr.user.saturating_sub(prev.user) + curr.nice.saturating_sub(prev.nice)) as f64
        / dt)
        * 100.0;
    let sys = ((curr.system.saturating_sub(prev.system)
        + curr.irq.saturating_sub(prev.irq)
        + curr.softirq.saturating_sub(prev.softirq)) as f64
        / dt)
        * 100.0;
    let steal = (curr.steal.saturating_sub(prev.steal) as f64 / dt) * 100.0;
    let idle = ((curr.idle.saturating_sub(prev.idle) + curr.iowait.saturating_sub(prev.iowait))
        as f64
        / dt)
        * 100.0;
    (round1(user), round1(sys), round1(steal), round1(idle))
}

/// Parses POSIX `df -PB1` output into the first matching `DfStat`.
pub fn parse_df_output(stdout: &str) -> Option<DfStat> {
    parse_df_all_mounts(stdout).into_iter().next()
}

/// Parses all mount rows from POSIX `df -PB1` output.
pub fn parse_df_all_mounts(stdout: &str) -> Vec<DfStat> {
    let mut rows = Vec::new();
    for line in stdout.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let (Ok(total_b), Ok(used_b), Ok(avail_b), Ok(pct_raw)) = (
            cols[1].parse::<f64>(),
            cols[2].parse::<f64>(),
            cols[3].parse::<f64>(),
            cols[4].trim_end_matches('%').parse::<u16>(),
        ) else {
            continue;
        };
        rows.push(DfStat {
            filesystem: cols[0].to_string(),
            mount: cols[5..].join(" "),
            total_gib: round1(total_b / BYTES_PER_GIB),
            used_gib: round1(used_b / BYTES_PER_GIB),
            avail_gib: round1(avail_b / BYTES_PER_GIB),
            used_pct: pct_raw.min(100) as u8,
        });
    }
    rows
}

pub fn strip_service_suffix(unit: &str) -> &str {
    unit.trim().trim_end_matches(".service")
}

/// Validates a systemd unit identifier so flags (leading `-`), path traversal,
/// or shell metacharacters can never cross process boundaries.
pub fn is_valid_unit_name(unit: &str) -> bool {
    let bytes = unit.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphanumeric() || first == b'_' || first == b'@') {
        return false;
    }
    unit.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
}

pub fn is_noise_service(unit_name: &str) -> bool {
    let clean = strip_service_suffix(unit_name);
    clean.is_empty()
        || SYSTEM_NOISE_UNIT_PREFIXES
            .iter()
            .any(|prefix| clean.starts_with(prefix))
}

/// Parses `systemctl list-units --type=service --no-legend --plain` rows.
pub fn parse_systemctl_list_units(stdout: &str) -> Vec<SystemctlUnitRow> {
    let mut rows = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let unit = strip_service_suffix(cols[0]).to_string();
        if unit.is_empty() {
            continue;
        }
        rows.push(SystemctlUnitRow {
            unit,
            load_state: cols[1].to_string(),
            active_state: cols[2].to_string(),
            sub_state: cols[3].to_string(),
            description: if cols.len() > 4 {
                cols[4..].join(" ")
            } else {
                String::new()
            },
        });
    }
    rows
}

pub fn parse_running_services(systemctl_stdout: &str) -> Vec<String> {
    parse_systemctl_list_units(systemctl_stdout)
        .into_iter()
        .filter(|row| row.active_state == "active" && !is_noise_service(&row.unit))
        .map(|row| row.unit)
        .take(MAX_REPORTED_SERVICES)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_meminfo_rss_df_and_systemctl() {
        let stat = "cpu  100 20 50 700 30 10 10 80\ncpu0 50 10 25 350 15 5 5 40\n";
        let s0 = parse_proc_stat_cpu(stat, "cpu").unwrap();
        let s1 = CpuSample {
            user: 150,
            nice: 30,
            system: 70,
            idle: 760,
            iowait: 40,
            irq: 15,
            softirq: 15,
            steal: 120,
        };
        let (u, sys, steal, idle) = compute_cpu_pcts(s0, s1);
        assert_eq!((u, sys, steal, idle), (30.0, 15.0, 20.0, 35.0));

        let status = "Name:\tcardo\nPid:\t1234\nVmRSS:\t   18432 kB\nThreads:\t4\n";
        assert_eq!(parse_proc_self_rss_kib(status), Some(18432));

        let mem =
            "MemTotal: 1048576 kB\nMemAvailable: 524288 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n";
        let ms = parse_meminfo(mem);
        assert_eq!(ms.mem_total_mib, 1024);
        assert_eq!(ms.mem_used_mib, 512);

        let df_raw = "Filesystem 1B-blocks Used Available Capacity Mounted on\n/dev/vda1 42949672960 21474836480 21474836480 50% /\n";
        let df = parse_df_output(df_raw).unwrap();
        assert_eq!(df.used_pct, 50);
        assert_eq!(df.total_gib, 40.0);

        let units = "systemd-journald.service loaded active running Journal\ncardo.service loaded active running Cardo Hub\n";
        assert_eq!(parse_running_services(units), vec!["cardo"]);
        assert!(is_valid_unit_name("cardo.service"));
        assert!(!is_valid_unit_name("--user"));
    }
}
