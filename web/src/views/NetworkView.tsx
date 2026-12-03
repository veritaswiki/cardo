/**
 * 我在解决什么问题？
 * Cloudflare 公网边缘、Tailscale 私网互联、多台远端节点与本机暴露端口之间容易黑盒失真；
 * 本页一屏呈现节点可达性、直连/中继延迟与真实入口流向，点击单节点按需展开硬件与服务详情抽屉。
 */

import { useCallback, useEffect, useState } from "react";
import { fetchNetwork } from "../api/client.ts";
import { CloseIcon } from "../components/Icons.tsx";
import {
  Badge,
  EmptyState,
  InlineErrorBanner,
  StatusDot,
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
import type {
  NetworkSnapshot,
  NodeStatus,
} from "../types/cardo.ts";

export interface NetworkViewProps {
  refreshSeq: number;
}

type FlowFilter = "all" | "cloudflare" | "tailscale";

function nodeTone(node: NodeStatus): "ok" | "warn" | "crit" {
  if (!node.reachable || node.error) return "crit";
  if (
    (node.cpu_steal_pct !== null && node.cpu_steal_pct >= 30) ||
    node.disks.some((d) => d.severity === "critical")
  ) {
    return "crit";
  }
  if (
    node.tailscale_relay ||
    (node.cpu_steal_pct !== null && node.cpu_steal_pct >= 15) ||
    node.disks.some((d) => d.severity === "warn") ||
    node.services.some((s) => !s.active)
  ) {
    return "warn";
  }
  return "ok";
}

function NodeDetailDrawer({
  node,
  onClose,
}: {
  node: NodeStatus;
  onClose: () => void;
}) {
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  const memSummary =
    node.mem_used_mib !== null && node.mem_total_mib !== null
      ? `${node.mem_used_mib} / ${node.mem_total_mib} MiB`
      : "—";

  const stealElevated =
    node.cpu_steal_pct !== null && node.cpu_steal_pct >= 20;

  return (
    <div
      className="drawer-scrim"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside
        className="drawer-panel"
        role="dialog"
        aria-modal="true"
        aria-label={`${node.display_name} details`}
      >
        <div className="drawer-head">
          <div className="cell-stack">
            <div className="cell-inline">
              <StatusDot tone={nodeTone(node)} />
              <h3 className="drawer-title">{node.display_name}</h3>
              <Badge tone="muted" mono>
                {node.role}
              </Badge>
            </div>
            <span className="drawer-subtitle">
              {node.id} · {node.source} · seen {formatRelativeTime(node.last_seen)}
            </span>
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={onClose}
            aria-label="Close node details"
          >
            <CloseIcon size={14} />
          </button>
        </div>

        <div className="drawer-body">
          {node.error ? (
            <div className="inline-error" role="alert">
              <span>{node.error}</span>
            </div>
          ) : null}

          <section className="section-block">
            <h4 className="section-eyebrow">Compute &amp; Connectivity</h4>
            <div className="kv-grid">
              <div className="kv-cell">
                <span className="kv-label">Tailscale IP</span>
                <span className="kv-value">{node.tailscale_ip ?? "local"}</span>
              </div>
              <div className="kv-cell">
                <span className="kv-label">Path / RTT</span>
                <span className="kv-value">
                  {node.tailscale_relay ? `Relay (${node.tailscale_relay})` : "Direct"} ·{" "}
                  {formatLatencyMs(node.rtt_ms)}
                </span>
              </div>
              <div className="kv-cell">
                <span className="kv-label">CPU User / Sys</span>
                <span className="kv-value">
                  {formatPct(node.cpu_user_pct)} / {formatPct(node.cpu_system_pct)}
                </span>
              </div>
              <div className="kv-cell">
                <span className="kv-label">CPU Steal%</span>
                <span className="kv-value">
                  {stealElevated ? (
                    <Badge tone="warn" mono>
                      {formatPct(node.cpu_steal_pct)}
                    </Badge>
                  ) : (
                    formatPct(node.cpu_steal_pct)
                  )}
                </span>
              </div>
              <div className="kv-cell">
                <span className="kv-label">Load 1m / Cores</span>
                <span className="kv-value">
                  {node.load_1m !== null ? node.load_1m.toFixed(2) : "—"} /{" "}
                  {node.cpu_cores ?? "—"}
                </span>
              </div>
              <div className="kv-cell">
                <span className="kv-label">Memory</span>
                <span className="kv-value">{memSummary}</span>
              </div>
              <div className="kv-cell">
                <span className="kv-label">Agent RSS</span>
                <span className="kv-value">
                  {node.rss_kib !== null ? formatBytes(node.rss_kib * 1024) : "—"}
                </span>
              </div>
              <div className="kv-cell">
                <span className="kv-label">Uptime</span>
                <span className="kv-value">{formatUptime(node.uptime_secs)}</span>
              </div>
            </div>
          </section>

          <section className="section-block">
            <h4 className="section-eyebrow">Disk Utilization ({node.disks.length})</h4>
            {node.disks.length === 0 ? (
              <EmptyState text="No disk telemetry reported for this node." />
            ) : (
              <div className="disk-list">
                {node.disks.map((disk) => {
                  const tone = severityTone(disk.severity);
                  const pct = Math.min(100, Math.max(0, disk.used_pct));
                  return (
                    <div key={`${disk.mount}-${disk.filesystem}`} className="disk-item">
                      <div className="disk-item-head">
                        <span className="mono cell-primary">
                          {disk.mount}{" "}
                          <span className="cell-sub">({disk.filesystem})</span>
                        </span>
                        <span className="mono">
                          {disk.used_gib.toFixed(1)} / {disk.total_gib.toFixed(1)} GiB (
                          {disk.used_pct}%)
                        </span>
                      </div>
                      <div className="meter-track" aria-hidden="true">
                        <div
                          className={`meter-fill meter-fill-${tone}`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          <section className="section-block">
            <h4 className="section-eyebrow">Service Units ({node.services.length})</h4>
            {node.services.length === 0 ? (
              <EmptyState text="No systemd units monitored on this node." />
            ) : (
              <div className="unit-list">
                {node.services.map((unit) => (
                  <div key={`${unit.scope}:${unit.name}`} className="unit-row">
                    <div className="cell-inline">
                      <StatusDot tone={unit.active ? "ok" : "crit"} />
                      <span className="mono cell-primary">{unit.name}</span>
                      <Badge tone="muted" mono>
                        {unit.scope}
                      </Badge>
                    </div>
                    <div className="cell-inline mono">
                      <span>{unit.state}</span>
                      {unit.memory_mib !== null ? (
                        <span className="cell-sub">{unit.memory_mib.toFixed(1)} MiB</span>
                      ) : null}
                      {unit.latency_ms !== null ? (
                        <span className="cell-sub">
                          {formatLatencyMs(unit.latency_ms)}
                        </span>
                      ) : null}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      </aside>
    </div>
  );
}

export function NetworkView({ refreshSeq }: NetworkViewProps) {
  const [snapshot, setSnapshot] = useState<NetworkSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [flowFilter, setFlowFilter] = useState<FlowFilter>("all");

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    try {
      const res = await fetchNetwork(signal);
      setSnapshot(res.data);
      setError(null);
    } catch (err) {
      if (signal?.aborted) return;
      setError(err instanceof Error ? err.message : "Failed to load network snapshot");
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const ctrl = new AbortController();
    void load(ctrl.signal);
    return () => ctrl.abort();
  }, [load, refreshSeq]);

  const selectedNode =
    snapshot?.nodes.find((n) => n.id === selectedNodeId) ?? null;

  if (error && !snapshot) {
    return <InlineErrorBanner message={error} onRetry={() => void load()} />;
  }

  if (!snapshot) {
    return (
      <EmptyState
        text={loading ? "Loading network topology..." : "No network snapshot available."}
      />
    );
  }

  const reachableNodes = snapshot.nodes.filter((n) => n.reachable).length;
  const showCloudflare = flowFilter === "all" || flowFilter === "cloudflare";
  const showTailscale = flowFilter === "all" || flowFilter === "tailscale";
  const visibleRouteCount =
    (showCloudflare ? snapshot.ingress_routes.length : 0) +
    (showTailscale ? snapshot.tailscale_exposures.length : 0);

  return (
    <div className="view-stack">
      {error ? (
        <InlineErrorBanner message={error} onRetry={() => void load()} />
      ) : null}

      {/* Top Node Interconnect Strip */}
      <section className="section-block">
        <header className="section-header">
          <div className="section-title-group">
            <h2 className="section-eyebrow">Node Interconnect</h2>
            <span className="section-count">
              {reachableNodes}/{snapshot.nodes.length} reachable
            </span>
          </div>
          <div className="section-actions">
            <Badge tone={snapshot.tailscale_online ? "ok" : "warn"} mono>
              {snapshot.tailscale_online
                ? `Tailnet Online${snapshot.tailscale_self_ip ? ` · ${snapshot.tailscale_self_ip}` : ""}`
                : "Tailnet Offline"}
            </Badge>
          </div>
        </header>

        {snapshot.nodes.length === 0 ? (
          <EmptyState text="No local or remote probe nodes registered." />
        ) : (
          <div className="node-strip">
            {snapshot.nodes.map((node) => {
              const tone = nodeTone(node);
              const isSelected = selectedNodeId === node.id;
              return (
                <button
                  key={node.id}
                  type="button"
                  className={`node-tile${isSelected ? " node-tile-selected" : ""}`}
                  onClick={() => setSelectedNodeId(node.id)}
                  aria-pressed={isSelected}
                >
                  <div className="node-tile-head">
                    <span className="node-tile-name">
                      <StatusDot tone={tone} />
                      <span>{node.display_name}</span>
                    </span>
                    <Badge tone="muted" mono>
                      {node.role}
                    </Badge>
                  </div>

                  <div className="node-tile-row">
                    <span className="mono">{node.tailscale_ip ?? "127.0.0.1"}</span>
                    <span className="mono">
                      {node.rtt_ms !== null ? formatLatencyMs(node.rtt_ms) : "local"}
                    </span>
                  </div>

                  <div className="node-tile-row">
                    {!node.reachable ? (
                      <Badge tone="crit">Unreachable</Badge>
                    ) : node.tailscale_relay ? (
                      <Badge tone="warn" mono>
                        Relay · {node.tailscale_relay}
                      </Badge>
                    ) : (
                      <Badge tone="ok">Direct</Badge>
                    )}
                    {node.cpu_steal_pct !== null && node.cpu_steal_pct >= 15 ? (
                      <Badge
                        tone={node.cpu_steal_pct >= 30 ? "crit" : "warn"}
                        mono
                      >
                        steal {formatPct(node.cpu_steal_pct)}
                      </Badge>
                    ) : (
                      <span className="cell-sub mono">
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

      {/* Unified Ingress & Exposure Flow Table */}
      <section className="section-block">
        <header className="section-header">
          <div className="section-title-group">
            <h2 className="section-eyebrow">Ingress &amp; Exposure Flow</h2>
            <span className="section-count">{visibleRouteCount}</span>
          </div>
          <div className="segment-group" role="tablist" aria-label="Exposure source filter">
            <button
              type="button"
              role="tab"
              aria-selected={flowFilter === "all"}
              className={`segment-btn${flowFilter === "all" ? " segment-btn-active" : ""}`}
              onClick={() => setFlowFilter("all")}
            >
              All
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={flowFilter === "cloudflare"}
              className={`segment-btn${flowFilter === "cloudflare" ? " segment-btn-active" : ""}`}
              onClick={() => setFlowFilter("cloudflare")}
            >
              Cloudflare ({snapshot.ingress_routes.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={flowFilter === "tailscale"}
              className={`segment-btn${flowFilter === "tailscale" ? " segment-btn-active" : ""}`}
              onClick={() => setFlowFilter("tailscale")}
            >
              Tailscale ({snapshot.tailscale_exposures.length})
            </button>
          </div>
        </header>

        {visibleRouteCount === 0 ? (
          <EmptyState text="No ingress routes or Tailscale Serve exposures match this filter." />
        ) : (
          <div className="table-surface">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Entry Point</th>
                  <th>Exposure / Track</th>
                  <th>Auth / Protocol</th>
                  <th>Target</th>
                  <th>Health &amp; Notes</th>
                </tr>
              </thead>
              <tbody>
                {showCloudflare
                  ? snapshot.ingress_routes.map((route) => (
                      <tr key={`cf-${route.id}`}>
                        <td>
                          <div className="cell-stack">
                            <span className="mono cell-primary">
                              {route.public_host}
                              {route.path_prefix}
                            </span>
                            <span className="cell-sub mono">{route.id}</span>
                          </div>
                        </td>
                        <td>
                          <div className="cell-inline">
                            <Badge tone="accent">
                              {exposureLabel(route.exposure)}
                            </Badge>
                            <Badge
                              tone={route.track === "primary" ? "ok" : "muted"}
                              mono
                            >
                              {route.track}
                            </Badge>
                          </div>
                        </td>
                        <td>
                          <Badge tone="muted" mono>
                            {route.auth_mode}
                          </Badge>
                        </td>
                        <td className="mono">
                          <span className="flow-arrow" aria-hidden="true">
                            →
                          </span>{" "}
                          {route.target}
                        </td>
                        <td>
                          <div className="cell-inline">
                            <StatusDot tone={healthTone(route.health)} />
                            <span>{route.health}</span>
                            {route.latency_ms !== null ? (
                              <span className="cell-sub mono">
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
                      <tr key={`ts-${exp.port}-${exp.target}-${idx}`}>
                        <td>
                          <div className="cell-stack">
                            <span className="mono cell-primary">
                              {exp.dns_name
                                ? `${exp.dns_name}:${exp.port}`
                                : `:${exp.port}`}
                            </span>
                            <span className="cell-sub mono">
                              tailscale serve · port {exp.port}
                            </span>
                          </div>
                        </td>
                        <td>
                          <Badge
                            tone={
                              exp.exposure === "tailscale_funnel"
                                ? "warn"
                                : "ok"
                            }
                          >
                            {exposureLabel(exp.exposure)}
                          </Badge>
                        </td>
                        <td>
                          <Badge tone="muted" mono>
                            {exp.protocol}
                          </Badge>
                        </td>
                        <td className="mono">
                          <span className="flow-arrow" aria-hidden="true">
                            →
                          </span>{" "}
                          {exp.target}
                        </td>
                        <td>
                          <span className="cell-sub">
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
