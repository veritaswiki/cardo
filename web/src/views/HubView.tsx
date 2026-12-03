/**
 * 我在解决什么问题？
 * 每天要在十几个割裂的网站、项目与 AI 工具之间来回切换；本页将其收口为一个极度克制的单一桌面门户，
 * 全绿时收起为静默状态胶囊，仅在节点、磁盘、隧道或服务异常时浮出告警，支持一键直达最优访问入口。
 */

import { useState } from "react";
import { ArrowUpRightIcon } from "../components/Icons.tsx";
import {
  Badge,
  EmptyState,
  InlineErrorBanner,
  StatusDot,
} from "../components/Primitives.tsx";
import {
  accessBadgeLabel,
  formatLatencyMs,
  formatRelativeTime,
  healthTone,
  severityTone,
  slotLabel,
} from "../lib/format.ts";
import type {
  HubSnapshot,
  PortalAccessBadge,
  PortalServiceView,
} from "../types/cardo.ts";

export interface HubViewProps {
  snapshot: HubSnapshot | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
}

function accessBadgeTone(
  badge: PortalAccessBadge,
): "accent" | "ok" | "muted" | "crit" {
  switch (badge) {
    case "local_loopback":
      return "accent";
    case "tailnet_direct":
      return "ok";
    case "cloudflare_public":
      return "muted";
    case "offline":
      return "crit";
  }
}

function ServiceTile({ service }: { service: PortalServiceView }) {
  const isOffline = service.access_badge === "offline" || !service.url;
  const tone = healthTone(service.health);

  const content = (
    <>
      <div className="service-tile-top">
        <div className="service-tile-identity">
          <StatusDot tone={tone} label={`Health: ${service.health}`} />
          <span className="service-tile-name">{service.name}</span>
        </div>
        {!isOffline ? (
          <ArrowUpRightIcon className="service-launch-icon" size={14} />
        ) : null}
      </div>

      <div className="service-tile-bottom">
        <div className="service-tile-meta">
          <Badge tone={accessBadgeTone(service.access_badge)}>
            {accessBadgeLabel(service.access_badge)}
          </Badge>
          {service.issue_badge ? (
            <Badge tone={tone === "crit" ? "crit" : "warn"}>
              {service.issue_badge}
            </Badge>
          ) : null}
        </div>
        {service.latency_ms !== null ? (
          <span className="service-latency num">
            {formatLatencyMs(service.latency_ms)}
          </span>
        ) : null}
      </div>
    </>
  );

  if (isOffline) {
    return (
      <div
        className="service-tile service-tile-offline"
        aria-disabled="true"
        title={`${service.name} is offline`}
      >
        {content}
      </div>
    );
  }

  return (
    <a
      className="service-tile"
      href={service.url}
      target="_blank"
      rel="noopener noreferrer"
      title={`Open ${service.name} (${service.url})`}
    >
      {content}
    </a>
  );
}

export function HubView({ snapshot, loading, error, onRetry }: HubViewProps) {
  const [showSlots, setShowSlots] = useState(false);

  if (error && !snapshot) {
    return <InlineErrorBanner message={error} onRetry={onRetry} />;
  }

  if (!snapshot) {
    return (
      <EmptyState text={loading ? "Loading hub state..." : "No hub snapshot available."} />
    );
  }

  const healthyModules = snapshot.modules.filter(
    (m) => m.health.status === "healthy",
  ).length;
  const totalModules = snapshot.modules.length;
  const hasAlerts = snapshot.alerts.length > 0;
  const hasCritical = snapshot.alerts.some((a) => a.severity === "critical");

  const updateSummary = snapshot.update.update_available && snapshot.update.latest_version
    ? `v${snapshot.update.latest_version} ready (${snapshot.update.state})`
    : `v${snapshot.update.current_version} · ${snapshot.update.state}`;

  return (
    <div className="view-stack">
      {error ? <InlineErrorBanner message={error} onRetry={onRetry} /> : null}

      {/* Exception-first top banner: collapses to a quiet 1-line capsule when all green */}
      {hasAlerts ? (
        <section
          className={`alert-banner${hasCritical ? " alert-banner-critical" : ""}`}
          aria-label="Active alerts"
        >
          <div className="alert-banner-head">
            <div className="quiet-capsule-left">
              <StatusDot
                tone={hasCritical ? "crit" : "warn"}
                label={`Overall: ${snapshot.overall}`}
              />
              <strong className="num">
                {snapshot.alerts.length} active alert
                {snapshot.alerts.length === 1 ? "" : "s"}
              </strong>
            </div>
            <div className="quiet-capsule-right">
              <span className="quiet-meta">
                Streams <strong className="mono">{snapshot.active_streams}</strong>
              </span>
              <button
                type="button"
                className="btn btn-ghost btn-sm mono"
                onClick={() => setShowSlots((prev) => !prev)}
                aria-expanded={showSlots}
              >
                Slots {healthyModules}/{totalModules}
              </button>
              <span className="quiet-meta mono">{updateSummary}</span>
            </div>
          </div>

          <ul className="alert-list">
            {snapshot.alerts.map((alert) => (
              <li key={alert.id} className="alert-row">
                <StatusDot
                  tone={severityTone(alert.severity)}
                  label={alert.severity}
                />
                <Badge tone={severityTone(alert.severity)} mono>
                  {alert.source}
                </Badge>
                <span className="alert-title">{alert.title}</span>
                <span className="alert-detail" title={alert.detail}>
                  {alert.detail}
                </span>
                <span className="cell-sub mono num">
                  {formatRelativeTime(alert.ts)}
                </span>
              </li>
            ))}
          </ul>
        </section>
      ) : (
        <section className="quiet-capsule" aria-label="System status">
          <div className="quiet-capsule-left">
            <StatusDot
              tone={severityTone(snapshot.overall)}
              label={`Overall: ${snapshot.overall}`}
            />
            <span className="cell-primary">All systems nominal</span>
            {snapshot.dropped_events > 0 ? (
              <Badge tone="warn" mono>
                {snapshot.dropped_events} dropped pulses
              </Badge>
            ) : null}
          </div>
          <div className="quiet-capsule-right">
            <span className="quiet-meta">
              Streams <strong className="mono">{snapshot.active_streams}</strong>
            </span>
            <button
              type="button"
              className="btn btn-ghost btn-sm mono"
              onClick={() => setShowSlots((prev) => !prev)}
              aria-expanded={showSlots}
            >
              Slots {healthyModules}/{totalModules}
            </button>
            <span className="quiet-meta mono" title={snapshot.update.defer_reasons.join("; ") || undefined}>
              {updateSummary}
            </span>
          </div>
        </section>
      )}

      {/* Optional compact Bagua 8-slot strip revealed only when clicked */}
      {showSlots && snapshot.modules.length > 0 ? (
        <section className="slot-strip" aria-label="Bagua module slots">
          {snapshot.modules.map((mod) => {
            const modTone =
              mod.health.status === "healthy"
                ? "ok"
                : mod.health.status === "degraded"
                  ? "warn"
                  : "crit";
            const reason =
              mod.health.status === "healthy" ? mod.state : mod.health.reason;
            return (
              <div
                key={mod.slot}
                className="slot-chip"
                title={`${mod.module_id} v${mod.version} (${reason})`}
              >
                <StatusDot tone={modTone} />
                <span className="cell-primary">{slotLabel(mod.slot)}</span>
                <span className="mono">{mod.version}</span>
                {mod.inflight > 0 ? (
                  <span className="mono">· {mod.inflight}</span>
                ) : null}
              </div>
            );
          })}
        </section>
      ) : null}

      {/* Restrained grouped service portal grid — flat tiles, zero nested cards */}
      {snapshot.groups.length === 0 ? (
        <EmptyState text="No portal services configured in cardo.yaml." />
      ) : (
        snapshot.groups.map((group) => (
          <section key={group.id} className="section-block">
            <header className="section-header">
              <div className="section-title-group">
                <h2 className="section-eyebrow">{group.title}</h2>
                <span className="section-count">{group.services.length}</span>
              </div>
            </header>
            <div className="portal-grid">
              {group.services.map((service) => (
                <ServiceTile key={service.id} service={service} />
              ))}
            </div>
          </section>
        ))
      )}
    </div>
  );
}
