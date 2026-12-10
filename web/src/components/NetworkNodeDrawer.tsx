import {
  formatBytes,
  formatLatencyMs,
  formatPct,
  formatRelativeTime,
  formatUptime,
  severityTone,
} from "../lib/format.ts";
import type { HealthStatus, NodeStatus, ServiceUnitStatus } from "../types/cardo.ts";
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

type Tone = "ok" | "warn" | "crit";

const STEAL_WARN_PCT = 20;
const STEAL_CRIT_PCT = 35;
const isFiniteNum = (n: number | null | undefined): n is number =>
  typeof n === "number" && Number.isFinite(n);
const clampPct = (n: number): number =>
  Number.isFinite(n) ? Math.min(100, Math.max(0, n)) : 0;
const fmtFixed = (n: number | null, digits: number): string =>
  isFiniteNum(n) ? n.toFixed(digits) : "—";

export function stealBadgeTone(pct: number | null): "warn" | "crit" | null {
  if (!isFiniteNum(pct)) return null;
  return pct >= STEAL_CRIT_PCT ? "crit" : pct >= STEAL_WARN_PCT ? "warn" : null;
}

export function utilTone(pct: number): Tone {
  if (!Number.isFinite(pct)) return "ok";
  return pct >= 85 ? "crit" : pct >= 65 ? "warn" : "ok";
}

export function nodeTone(node: NodeStatus): Tone {
  const steal = stealBadgeTone(node.cpu_steal_pct);
  if (
    !node.reachable ||
    node.error ||
    steal === "crit" ||
    node.disks.some((d) => d.severity === "critical")
  ) {
    return "crit";
  }
  if (
    node.tailscale_relay ||
    steal === "warn" ||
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

export function nodeTileDotTone(node: NodeStatus): Tone {
  if (!node.reachable || node.error) return "crit";
  return nodeTone(node) === "ok" ? "ok" : "warn";
}

export function nodeToneLabel(tone: Tone): string {
  return tone === "ok" ? "Node healthy" : tone === "warn" ? "Node degraded" : "Node critical";
}

export function nodeRttLabel(node: NodeStatus): string {
  if (isFiniteNum(node.rtt_ms)) return formatLatencyMs(node.rtt_ms);
  if (!node.reachable) return "offline";
  return node.source === "local" ? "local" : "—";
}

export function unitTone(unit: ServiceUnitStatus): Tone {
  const st = unit.state.trim().toLowerCase();
  if (!unit.active || st === "failed" || st === "inactive" || st === "dead") return "crit";
  if (st === "degraded" || st === "activating" || st === "reloading") return "warn";
  return "ok";
}

export function totalCpuPct(node: NodeStatus): number | null {
  if (node.cpu_user_pct === null && node.cpu_system_pct === null) return null;
  const sum = (node.cpu_user_pct ?? 0) + (node.cpu_system_pct ?? 0) + (node.cpu_steal_pct ?? 0);
  return Number.isFinite(sum) ? clampPct(sum) : null;
}

export function memUsagePct(node: NodeStatus): number | null {
  if (!isFiniteNum(node.mem_used_mib) || !isFiniteNum(node.mem_total_mib) || node.mem_total_mib <= 0) {
    return null;
  }
  return Math.min(100, Math.max(0, (node.mem_used_mib / node.mem_total_mib) * 100));
}

export function NodeDetailDrawer({ node, onClose }: { node: NodeStatus; onClose: () => void }) {
  const tone = nodeTone(node);
  const cpuPct = totalCpuPct(node);
  const memPct = memUsagePct(node);
  const stealTone = stealBadgeTone(node.cpu_steal_pct);
  const pathValue = !node.reachable
    ? "Unreachable"
    : `${node.tailscale_relay ? `Relay (${node.tailscale_relay})` : "Direct"} · ${formatLatencyMs(node.rtt_ms)}`;
  const memValue =
    isFiniteNum(node.mem_used_mib) && isFiniteNum(node.mem_total_mib)
      ? `${node.mem_used_mib} / ${node.mem_total_mib} MiB`
      : "—";

  return (
    <Drawer
      title={node.display_name}
      titlePrefix={<StatusDot tone={nodeTileDotTone(node)} label={nodeToneLabel(tone)} />}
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
          <KvItem label="Path / RTT" value={pathValue} />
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
            {isFiniteNum(node.cpu_steal_pct) ? (
              <MicroBar
                ratio={clampPct(node.cpu_steal_pct) / 100}
                tone={stealTone ?? "ok"}
                label={`CPU steal ${node.cpu_steal_pct.toFixed(1)}%`}
              />
            ) : null}
          </KvItem>
          <KvItem
            label="Load 1m / Cores"
            value={`${fmtFixed(node.load_1m, 2)} / ${node.cpu_cores ?? "—"}`}
          />
          <KvItem label="Memory" value={memValue}>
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
            value={isFiniteNum(node.rss_kib) ? formatBytes(node.rss_kib * 1024) : "—"}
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
            {node.disks.map((disk) => {
              const diskPct = clampPct(disk.used_pct);
              return (
                <div key={`${disk.mount}-${disk.filesystem}`} class="disk-item">
                  <div class="disk-item-head">
                    <span class="mono cell-primary">
                      {disk.mount} <span class="cell-sub">({disk.filesystem})</span>
                    </span>
                    <span class="mono">
                      {fmtFixed(disk.used_gib, 1)} / {fmtFixed(disk.total_gib, 1)} GiB ({diskPct}%)
                    </span>
                  </div>
                  <MicroBar
                    ratio={diskPct / 100}
                    tone={severityTone(disk.severity)}
                    label={`${disk.mount} disk usage ${diskPct}%`}
                  />
                </div>
              );
            })}
          </div>
        )}
      </section>

      <section class="section-block">
        <h4 class="section-eyebrow">Service Units ({node.services.length})</h4>
        {node.services.length === 0 ? (
          <EmptyState text="No systemd units monitored on this node." />
        ) : (
          <div class="unit-list">
            {node.services.map((unit) => (
              <div key={`${unit.scope}:${unit.name}`} class="unit-row">
                <div class="unit-ident">
                  <StatusDot tone={unitTone(unit)} label={`Unit ${unit.state}`} />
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
                    {isFiniteNum(unit.memory_mib) ? `${unit.memory_mib.toFixed(1)} MiB` : "—"}
                  </span>
                  <span class="cell-sub">
                    {isFiniteNum(unit.latency_ms) ? formatLatencyMs(unit.latency_ms) : "—"}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </Drawer>
  );
}
