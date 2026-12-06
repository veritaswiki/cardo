/**
 * Node hardware, CPU/RAM/disk telemetry, and systemd unit detail drawer extracted from NetworkView.
 */

import {
  formatBytes,
  formatLatencyMs,
  formatPct,
  formatRelativeTime,
  formatUptime,
  severityTone,
} from "../lib/format.ts";
import type {
  HealthStatus,
  NodeStatus,
  ServiceUnitStatus,
} from "../types/cardo.ts";
import { Drawer } from "./Drawer.tsx";
import {
  Badge,
  EmptyState,
  InlineBanner,
  KvItem,
  MetaText,
  MicroBar,
  StatusDot,
} from "./Primitives.tsx";

const STEAL_WARN_PCT = 20;
const STEAL_CRIT_PCT = 35;

export function stealBadgeTone(pct: number | null): "warn" | "crit" | null {
  if (pct === null) return null;
  if (pct >= STEAL_CRIT_PCT) return "crit";
  return pct >= STEAL_WARN_PCT ? "warn" : null;
}

export function utilTone(pct: number): "ok" | "warn" | "crit" {
  return pct >= 85 ? "crit" : pct >= 65 ? "warn" : "ok";
}

export function nodeTone(node: NodeStatus): "ok" | "warn" | "crit" {
  if (
    !node.reachable ||
    node.error ||
    (node.cpu_steal_pct !== null && node.cpu_steal_pct >= STEAL_CRIT_PCT) ||
    node.disks.some((d) => d.severity === "critical")
  ) {
    return "crit";
  }
  if (
    node.tailscale_relay ||
    (node.cpu_steal_pct !== null && node.cpu_steal_pct >= STEAL_WARN_PCT) ||
    node.disks.some((d) => d.severity === "warn") ||
    node.services.some((s) => !s.active)
  ) {
    return "warn";
  }
  return "ok";
}

export function nodeHealth(node: NodeStatus): HealthStatus {
  const tone = nodeTone(node);
  return tone === "ok" ? "healthy" : tone === "warn" ? "degraded" : "unhealthy";
}

export function nodeTileDotTone(node: NodeStatus): "ok" | "warn" | "crit" {
  if (!node.reachable || node.error) {
    return "crit";
  }
  const full = nodeTone(node);
  return full === "ok" ? "ok" : "warn";
}

export function nodeToneLabel(tone: "ok" | "warn" | "crit"): string {
  return tone === "ok"
    ? "Node healthy"
    : tone === "warn"
      ? "Node degraded"
      : "Node critical";
}

export function nodeRttLabel(node: NodeStatus): string {
  if (node.rtt_ms !== null) return formatLatencyMs(node.rtt_ms);
  if (!node.reachable) return "offline";
  return node.source === "local" ? "local" : "—";
}

export function unitTone(unit: ServiceUnitStatus): "ok" | "warn" | "crit" {
  const st = unit.state.toLowerCase();
  if (!unit.active || st === "failed" || st === "inactive" || st === "dead") {
    return "crit";
  }
  if (st === "degraded" || st === "activating" || st === "reloading") {
    return "warn";
  }
  return "ok";
}

export function totalCpuPct(node: NodeStatus): number | null {
  if (node.cpu_user_pct === null && node.cpu_system_pct === null) return null;
  return Math.min(
    100,
    Math.max(
      0,
      (node.cpu_user_pct ?? 0) +
        (node.cpu_system_pct ?? 0) +
        (node.cpu_steal_pct ?? 0),
    ),
  );
}

export function memUsagePct(node: NodeStatus): number | null {
  if (
    node.mem_used_mib === null ||
    node.mem_total_mib === null ||
    node.mem_total_mib <= 0
  ) {
    return null;
  }
  return Math.min(100, Math.max(0, (node.mem_used_mib / node.mem_total_mib) * 100));
}

export function NodeDetailDrawer({
  node,
  onClose,
}: {
  node: NodeStatus;
  onClose: () => void;
}) {
  const tone = nodeTone(node);
  const cpuPct = totalCpuPct(node);
  const memPct = memUsagePct(node);
  const stealTone = stealBadgeTone(node.cpu_steal_pct);

  return (
    <Drawer
      title={node.display_name}
      titlePrefix={
        <StatusDot
          tone={nodeTileDotTone(node)}
          label={nodeToneLabel(tone)}
        />
      }
      titleSuffix={
        <MetaText tone="muted" mono>
          {node.role}
        </MetaText>
      }
      subtitle={`${node.id} · ${node.source} · seen ${formatRelativeTime(node.last_seen)}`}
      closeLabel="Close node details"
      entity="node"
      entityId={node.id}
      onClose={onClose}
    >
      {node.error ? (
        <InlineBanner tone="crit">
          <span>{node.error}</span>
        </InlineBanner>
      ) : null}

      <section class="section-block">
        <h4 class="section-eyebrow">Compute &amp; Connectivity</h4>
        <dl class="kv-grid">
          <KvItem label="Tailscale IP" value={node.tailscale_ip ?? "local"} />
          <KvItem
            label="Path / RTT"
            value={
              !node.reachable
                ? "Unreachable"
                : `${node.tailscale_relay ? `Relay (${node.tailscale_relay})` : "Direct"} · ${formatLatencyMs(node.rtt_ms)}`
            }
          />
          <KvItem
            label="CPU User / Sys"
            value={`${formatPct(node.cpu_user_pct)} / ${formatPct(node.cpu_system_pct)}`}
          >
            {cpuPct !== null ? (
              <MicroBar
                ratio={cpuPct / 100}
                tone={utilTone(cpuPct)}
                label={`CPU utilization ${cpuPct.toFixed(0)}%`}
              />
            ) : null}
          </KvItem>
          <KvItem
            label="CPU Steal%"
            value={
              stealTone ? (
                <Badge tone={stealTone} mono>
                  {formatPct(node.cpu_steal_pct)}
                </Badge>
              ) : (
                formatPct(node.cpu_steal_pct)
              )
            }
          >
            {node.cpu_steal_pct !== null ? (
              <MicroBar
                ratio={node.cpu_steal_pct / 100}
                tone={stealTone ?? "ok"}
                label={`CPU steal ${node.cpu_steal_pct.toFixed(1)}%`}
              />
            ) : null}
          </KvItem>
          <KvItem
            label="Load 1m / Cores"
            value={`${node.load_1m !== null ? node.load_1m.toFixed(2) : "—"} / ${node.cpu_cores ?? "—"}`}
          />
          <KvItem
            label="Memory"
            value={
              node.mem_used_mib !== null && node.mem_total_mib !== null
                ? `${node.mem_used_mib} / ${node.mem_total_mib} MiB`
                : "—"
            }
          >
            {memPct !== null ? (
              <MicroBar
                ratio={memPct / 100}
                tone={utilTone(memPct)}
                label={`Memory utilization ${memPct.toFixed(0)}%`}
              />
            ) : null}
          </KvItem>
          <KvItem
            label="Agent RSS"
            value={node.rss_kib !== null ? formatBytes(node.rss_kib * 1024) : "—"}
          />
          <KvItem label="Uptime" value={formatUptime(node.uptime_secs)} />
        </dl>
      </section>

      <section class="section-block">
        <h4 class="section-eyebrow">Disk Utilization ({node.disks.length})</h4>
        {node.disks.length === 0 ? (
          <EmptyState text="No disk telemetry reported for this node." />
        ) : (
          <div class="disk-list">
            {node.disks.map((disk) => (
              <div key={`${disk.mount}-${disk.filesystem}`} class="disk-item">
                <div class="disk-item-head">
                  <span class="mono cell-primary">
                    {disk.mount}{" "}
                    <span class="cell-sub">({disk.filesystem})</span>
                  </span>
                  <span class="mono">
                    {disk.used_gib.toFixed(1)} / {disk.total_gib.toFixed(1)} GiB (
                    {disk.used_pct}%)
                  </span>
                </div>
                <MicroBar
                  ratio={disk.used_pct / 100}
                  tone={severityTone(disk.severity)}
                  label={`${disk.mount} disk usage ${disk.used_pct}%`}
                />
              </div>
            ))}
          </div>
        )}
      </section>

      <section class="section-block">
        <h4 class="section-eyebrow">Service Units ({node.services.length})</h4>
        {node.services.length === 0 ? (
          <EmptyState text="No systemd units monitored on this node." />
        ) : (
          <div class="unit-list">
            {node.services.map((unit) => {
              const uTone = unitTone(unit);
              return (
                <div key={`${unit.scope}:${unit.name}`} class="unit-row">
                  <div class="unit-ident">
                    <StatusDot tone={uTone} label={`Unit ${unit.state}`} />
                    <span class="mono cell-primary unit-name" title={unit.name}>
                      {unit.name}
                    </span>
                    <MetaText tone="muted" mono>
                      {unit.scope}
                    </MetaText>
                  </div>
                  <div class="unit-metrics mono">
                    <span>{unit.state}</span>
                    <span class="cell-sub">
                      {unit.memory_mib !== null
                        ? `${unit.memory_mib.toFixed(1)} MiB`
                        : "—"}
                    </span>
                    <span class="cell-sub">
                      {unit.latency_ms !== null
                        ? formatLatencyMs(unit.latency_ms)
                        : "—"}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </Drawer>
  );
}

