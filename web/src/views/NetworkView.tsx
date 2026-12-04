/**
 * 我在解决什么问题？
 * Cloudflare 公网边缘、Tailscale 私网互联、多台远端节点与本机暴露端口之间容易黑盒失真；
 * 本页一屏呈现节点可达性、直连/中继延迟与真实入口流向，点击单节点按需展开硬件与服务详情抽屉。
 */

import { useEffect, useState } from "preact/hooks";
import { CACHE_KEYS, fetchNetwork } from "../api/client.ts";
import { Drawer } from "../components/Drawer.tsx";
import {
  Badge,
  EmptyState,
  InlineBanner,
  InlineErrorBanner,
  KvItem,
  MetaText,
  MicroBar,
  SectionHeader,
  StatusDot,
  ViewSkeleton,
} from "../components/Primitives.tsx";
import {
  exposureLabel,
  formatBytes,
  formatLatencyMs,
  formatPct,
  formatRelativeTime,
  formatUptime,
  healthTone,
  severityTone,
} from "../lib/format.ts";
import { useResource } from "../lib/useResource.ts";
import type {
  HealthStatus,
  NetworkSnapshot,
  NodeStatus,
  ServiceUnitStatus,
} from "../types/cardo.ts";

export interface NetworkViewProps {
  refreshSeq: number;
  focusNodeId?: string | null;
  onFocusNodeConsumed?: () => void;
}

type FlowFilter = "all" | "cloudflare" | "tailscale";

const STEAL_WARN_PCT = 20;
const STEAL_CRIT_PCT = 35;
const ROUTE_COLS = [
  "Entry Point",
  "Exposure / Track",
  "Auth / Protocol",
  "Target",
  "Health & Notes",
];

function stealBadgeTone(pct: number | null): "warn" | "crit" | null {
  if (pct === null) return null;
  if (pct >= STEAL_CRIT_PCT) return "crit";
  return pct >= STEAL_WARN_PCT ? "warn" : null;
}

function utilTone(pct: number): "ok" | "warn" | "crit" {
  return pct >= 85 ? "crit" : pct >= 65 ? "warn" : "ok";
}

function nodeTone(node: NodeStatus): "ok" | "warn" | "crit" {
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

function nodeHealth(node: NodeStatus): HealthStatus {
  const tone = nodeTone(node);
  return tone === "ok" ? "healthy" : tone === "warn" ? "degraded" : "unhealthy";
}

function nodeTileDotTone(node: NodeStatus): "ok" | "warn" | "crit" {
  if (!node.reachable || node.error) {
    return "crit";
  }
  const full = nodeTone(node);
  return full === "ok" ? "ok" : "warn";
}

function nodeToneLabel(tone: "ok" | "warn" | "crit"): string {
  return tone === "ok"
    ? "Node healthy"
    : tone === "warn"
      ? "Node degraded"
      : "Node critical";
}

function nodeRttLabel(node: NodeStatus): string {
  if (node.rtt_ms !== null) return formatLatencyMs(node.rtt_ms);
  if (!node.reachable) return "offline";
  return node.source === "local" ? "local" : "—";
}

function unitTone(unit: ServiceUnitStatus): "ok" | "warn" | "crit" {
  const st = unit.state.toLowerCase();
  if (!unit.active || st === "failed" || st === "inactive" || st === "dead") {
    return "crit";
  }
  if (st === "degraded" || st === "activating" || st === "reloading") {
    return "warn";
  }
  return "ok";
}

function totalCpuPct(node: NodeStatus): number | null {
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

function memUsagePct(node: NodeStatus): number | null {
  if (
    node.mem_used_mib === null ||
    node.mem_total_mib === null ||
    node.mem_total_mib <= 0
  ) {
    return null;
  }
  return Math.min(100, Math.max(0, (node.mem_used_mib / node.mem_total_mib) * 100));
}

function NodeDetailDrawer({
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

export function NetworkView({
  refreshSeq,
  focusNodeId = null,
  onFocusNodeConsumed,
}: NetworkViewProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(focusNodeId);
  const [flowFilter, setFlowFilter] = useState<FlowFilter>("all");

  useEffect(() => {
    if (focusNodeId) {
      setSelectedNodeId(focusNodeId);
      onFocusNodeConsumed?.();
    }
  }, [focusNodeId, onFocusNodeConsumed]);

  const {
    data: snapshot,
    loading,
    error,
    reload,
  } = useResource<NetworkSnapshot>(
    (signal) => fetchNetwork(signal).then((res) => res.data),
    {
      cacheKey: CACHE_KEYS.network,
      refreshSeq,
      errorFallback: "Failed to load network snapshot",
    },
  );

  const selectedNode =
    snapshot?.nodes.find((n) => n.id === selectedNodeId) ?? null;

  if (error && !snapshot) {
    return (
      <div class="view-stack" data-cardo-view="network">
        <InlineErrorBanner message={error} onRetry={reload} />
      </div>
    );
  }

  if (!snapshot) {
    return (
      <div class="view-stack" data-cardo-view="network">
        {loading ? (
          <ViewSkeleton variant="network" />
        ) : (
          <EmptyState
            text="No network snapshot available."
            actionLabel="Retry"
            onAction={reload}
          />
        )}
      </div>
    );
  }

  const reachableNodes = snapshot.nodes.filter((n) => n.reachable).length;
  const showCloudflare = flowFilter === "all" || flowFilter === "cloudflare";
  const showTailscale = flowFilter === "all" || flowFilter === "tailscale";
  const visibleRouteCount =
    (showCloudflare ? snapshot.ingress_routes.length : 0) +
    (showTailscale ? snapshot.tailscale_exposures.length : 0);

  return (
    <div class="view-stack" data-cardo-view="network">
      {error ? <InlineErrorBanner message={error} onRetry={reload} /> : null}

      <section class="section-block">
        <SectionHeader
          title="Node Interconnect"
          count={`${reachableNodes}/${snapshot.nodes.length} reachable`}
          actions={
            <span class="cell-inline">
              <StatusDot
                tone={snapshot.tailscale_online ? "ok" : "warn"}
                label={snapshot.tailscale_online ? "Tailnet online" : "Tailnet offline"}
              />
              <MetaText tone={snapshot.tailscale_online ? "ok" : "warn"} mono>
                {snapshot.tailscale_online
                  ? `Tailnet Online${snapshot.tailscale_self_ip ? ` · ${snapshot.tailscale_self_ip}` : ""}`
                  : "Tailnet Offline"}
              </MetaText>
            </span>
          }
        />

        {snapshot.nodes.length === 0 ? (
          <EmptyState text="No local or remote probe nodes registered." />
        ) : (
          <div class="node-strip">
            {snapshot.nodes.map((node) => {
              const tone = nodeTone(node);
              const stealTone = stealBadgeTone(node.cpu_steal_pct);
              const isSelected = selectedNodeId === node.id;
              const cpuPct = totalCpuPct(node);
              const memPct = memUsagePct(node);

              return (
                <button
                  key={node.id}
                  type="button"
                  class={`node-tile${isSelected ? " node-tile-selected" : ""}`}
                  onClick={() => setSelectedNodeId(node.id)}
                  aria-pressed={isSelected}
                  data-cardo-entity="node"
                  data-cardo-id={node.id}
                  data-cardo-health={nodeHealth(node)}
                >
                  <div class="node-tile-head">
                    <span class="node-tile-name">
                      <StatusDot
                        tone={nodeTileDotTone(node)}
                        label={nodeToneLabel(tone)}
                      />
                      <span class="node-tile-title">{node.display_name}</span>
                    </span>
                    <MetaText tone="muted" mono>
                      {node.role}
                    </MetaText>
                  </div>

                  <div class="node-tile-row">
                    <span class="mono">{node.tailscale_ip ?? "127.0.0.1"}</span>
                    <span class="mono">{nodeRttLabel(node)}</span>
                  </div>

                  {cpuPct !== null || memPct !== null ? (
                    <div class="node-tile-meters">
                      <div class="node-meter">
                        <div class="node-meter-label mono">
                          <span>CPU</span>
                          <span>{cpuPct !== null ? `${cpuPct.toFixed(0)}%` : "—"}</span>
                        </div>
                        <MicroBar
                          ratio={cpuPct !== null ? cpuPct / 100 : 0}
                          tone={cpuPct !== null ? utilTone(cpuPct) : "muted"}
                        />
                      </div>
                      <div class="node-meter">
                        <div class="node-meter-label mono">
                          <span>MEM</span>
                          <span>{memPct !== null ? `${memPct.toFixed(0)}%` : "—"}</span>
                        </div>
                        <MicroBar
                          ratio={memPct !== null ? memPct / 100 : 0}
                          tone={memPct !== null ? utilTone(memPct) : "muted"}
                        />
                      </div>
                    </div>
                  ) : null}

                  <div class="node-tile-row">
                    {!node.reachable ? (
                      <MetaText tone="crit">Unreachable</MetaText>
                    ) : node.tailscale_relay ? (
                      <MetaText tone="warn" mono>
                        Relay · {node.tailscale_relay}
                      </MetaText>
                    ) : (
                      <MetaText tone="ok">Direct</MetaText>
                    )}
                    {stealTone ? (
                      <MetaText tone={stealTone} mono>
                        steal {formatPct(node.cpu_steal_pct)}
                      </MetaText>
                    ) : (
                      <span class="cell-sub mono">
                        {formatRelativeTime(node.last_seen)}
                      </span>
                    )}
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </section>

      <section class="section-block">
        <SectionHeader
          title="Ingress & Exposure Flow"
          count={visibleRouteCount}
          actions={
            <div class="segment-group" role="group" aria-label="Exposure source filter">
              {(
                [
                  ["all", "All"],
                  ["cloudflare", `Cloudflare (${snapshot.ingress_routes.length})`],
                  ["tailscale", `Tailscale (${snapshot.tailscale_exposures.length})`],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  aria-pressed={flowFilter === id}
                  class={`segment-btn${flowFilter === id ? " segment-btn-active" : ""}`}
                  onClick={() => setFlowFilter(id)}
                >
                  {label}
                </button>
              ))}
            </div>
          }
        />

        {visibleRouteCount === 0 ? (
          <EmptyState text="No ingress routes or Tailscale Serve exposures match this filter." />
        ) : (
          <div class="table-surface">
            <table class="data-table">
              <thead>
                <tr>
                  {ROUTE_COLS.map((c) => (
                    <th key={c}>{c}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {showCloudflare
                  ? snapshot.ingress_routes.map((route) => (
                      <tr
                        key={`cf-${route.id}`}
                        data-cardo-entity="route"
                        data-cardo-id={route.id}
                        data-cardo-health={route.health}
                      >
                        <td data-label="Entry Point">
                          <div class="cell-stack">
                            <span class="mono cell-primary">
                              {route.public_host}
                              {route.path_prefix}
                            </span>
                            <span class="cell-sub mono">{route.id}</span>
                          </div>
                        </td>
                        <td data-label="Exposure / Track">
                          <div class="cell-inline">
                            <MetaText tone="accent">
                              {exposureLabel(route.exposure)}
                            </MetaText>
                            <span class="cell-sub" aria-hidden="true">
                              ·
                            </span>
                            <MetaText
                              tone={route.track === "primary" ? "ok" : "muted"}
                              mono
                            >
                              {route.track}
                            </MetaText>
                          </div>
                        </td>
                        <td data-label="Auth / Protocol">
                          <MetaText tone="muted" mono>
                            {route.auth_mode}
                          </MetaText>
                        </td>
                        <td class="mono" data-label="Target">
                          <span class="target-flow">
                            <span class="flow-arrow" aria-hidden="true">
                              →
                            </span>
                            <span>{route.target}</span>
                          </span>
                        </td>
                        <td data-label="Health / Probe">
                          <div class="cell-inline">
                            <StatusDot
                              tone={healthTone(route.health)}
                              label={`Health: ${route.health}`}
                            />
                            <span>{route.health}</span>
                            {route.latency_ms !== null ? (
                              <span class="cell-sub mono">
                                {formatLatencyMs(route.latency_ms)}
                              </span>
                            ) : null}
                          </div>
                        </td>
                      </tr>
                    ))
                  : null}

                {showTailscale
                  ? snapshot.tailscale_exposures.map((exp, idx) => (
                      <tr
                        key={`ts-${exp.port}-${exp.target}-${idx}`}
                        data-cardo-entity="exposure"
                        data-cardo-id={`${exp.exposure}:${exp.port}`}
                        data-cardo-health="healthy"
                      >
                        <td data-label="Entry Point">
                          <div class="cell-stack">
                            <span class="mono cell-primary">
                              {exp.dns_name
                                ? `${exp.dns_name}:${exp.port}`
                                : `:${exp.port}`}
                            </span>
                            <span class="cell-sub mono">
                              tailscale serve · port {exp.port}
                            </span>
                          </div>
                        </td>
                        <td data-label="Exposure / Track">
                          <MetaText
                            tone={exp.exposure === "tailscale_funnel" ? "warn" : "ok"}
                          >
                            {exposureLabel(exp.exposure)}
                          </MetaText>
                        </td>
                        <td data-label="Auth / Protocol">
                          <MetaText tone="muted" mono>
                            {exp.protocol}
                          </MetaText>
                        </td>
                        <td class="mono" data-label="Target">
                          <span class="target-flow">
                            <span class="flow-arrow" aria-hidden="true">
                              →
                            </span>
                            <span>{exp.target}</span>
                          </span>
                        </td>
                        <td data-label="Health / Probe">
                          <span class="cell-sub">
                            {exp.note || "Active exposure"}
                          </span>
                        </td>
                      </tr>
                    ))
                  : null}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selectedNode ? (
        <NodeDetailDrawer
          node={selectedNode}
          onClose={() => setSelectedNodeId(null)}
        />
      ) : null}
    </div>
  );
}
