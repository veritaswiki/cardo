/**
 * 我在解决什么问题？
 * Cloudflare 公网边缘、Tailscale 私网互联、多台远端节点与本机暴露端口之间容易黑盒失真；
 * 本页一屏呈现节点可达性、直连/中继延迟与真实入口流向，点击单节点按需展开硬件与服务详情抽屉。
 */

import { useEffect, useState } from "preact/hooks";
import { CACHE_KEYS, fetchNetwork } from "../api/client.ts";
import {
  NodeDetailDrawer,
  memUsagePct,
  nodeHealth,
  nodeRttLabel,
  nodeTileDotTone,
  nodeTone,
  nodeToneLabel,
  stealBadgeTone,
  totalCpuPct,
  utilTone,
} from "../components/NetworkNodeDrawer.tsx";
import {
  EmptyState,
  InlineErrorBanner,
  MetaText,
  MicroBar,
  SectionHeader,
  StatusDot,
  ViewSkeleton,
} from "../components/Primitives.tsx";
import {
  exposureLabel,
  formatLatencyMs,
  formatPct,
  formatRelativeTime,
  healthTone,
} from "../lib/format.ts";
import { useResource } from "../lib/useResource.ts";
import type { NetworkSnapshot } from "../types/cardo.ts";

export interface NetworkViewProps {
  refreshSeq: number;
  focusNodeId?: string | null;
  onFocusNodeConsumed?: () => void;
}

type FlowFilter = "all" | "cloudflare" | "tailscale";

const ROUTE_COLS = [
  "Entry Point",
  "Exposure / Track",
  "Auth / Protocol",
  "Target",
  "Health & Notes",
];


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
