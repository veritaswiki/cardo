/**
 * 我在解决什么问题？
 * 每天要在十几个割裂的网站、项目与 AI 工具之间来回切换；本页将其收口为一个极度克制的单一桌面门户，
 * 全绿时收起为静默状态胶囊，仅在节点、磁盘、隧道或服务异常时浮出告警，支持一键直达最优访问入口。
 */

import { useState } from "preact/hooks";
import { ArrowUpRightIcon } from "../components/Icons.tsx";
import {
  EmptyState,
  InlineErrorBanner,
  MetaText,
  SectionHeader,
  StatusDot,
  ViewSkeleton,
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
      <div class="service-tile-top">
        <div class="service-tile-identity">
          <StatusDot tone={tone} label={`Health: ${service.health}`} />
          <span class="service-tile-name">{service.name}</span>
        </div>
        {!isOffline ? (
          <ArrowUpRightIcon class="service-launch-icon" size={14} />
        ) : null}
      </div>

      <div class="service-tile-bottom">
        <div class="service-tile-meta">
          <MetaText tone={accessBadgeTone(service.access_badge)}>
            {accessBadgeLabel(service.access_badge)}
          </MetaText>
          {service.issue_badge ? (
            <>
              <span class="cell-sub" aria-hidden="true">
                ·
              </span>
              <MetaText tone={tone === "crit" ? "crit" : "warn"}>
                {service.issue_badge}
              </MetaText>
            </>
          ) : null}
        </div>
        {service.latency_ms !== null ? (
          <span class="service-latency num">
            {formatLatencyMs(service.latency_ms)}
          </span>
        ) : null}
      </div>
    </>
  );

  if (isOffline) {
    return (
      <div
        class="service-tile service-tile-offline"
        aria-disabled="true"
        data-cardo-entity="service"
        data-cardo-id={service.id}
        data-cardo-health={service.health}
        title={`${service.name} is offline`}
      >
        {content}
      </div>
    );
  }

  return (
    <a
      class="service-tile"
      href={service.url}
      target="_blank"
      rel="noopener noreferrer"
      data-cardo-entity="service"
      data-cardo-id={service.id}
      data-cardo-health={service.health}
      title={`Open ${service.name} (${service.url})`}
    >
      {content}
    </a>
  );
}

export function HubView({ snapshot, loading, error, onRetry }: HubViewProps) {
  const [slotsOverride, setSlotsOverride] = useState<boolean | null>(null);

  if (error && !snapshot) {
    return (
      <div class="view-stack" data-cardo-view="hub">
        <InlineErrorBanner message={error} onRetry={onRetry} />
      </div>
    );
  }

  if (!snapshot) {
    return (
      <div class="view-stack" data-cardo-view="hub">
        {loading ? (
          <ViewSkeleton variant="hub" />
        ) : (
          <EmptyState
            text="No hub snapshot available."
            actionLabel="Retry"
            onAction={onRetry}
          />
        )}
      </div>
    );
  }

  const healthyModules = snapshot.modules.filter(
    (m) => m.health.status === "healthy",
  ).length;
  const hasUnhealthyModules = healthyModules < snapshot.modules.length;
  const showSlots = slotsOverride ?? hasUnhealthyModules;
  const hasAlerts = snapshot.alerts.length > 0;
  const hasCritical = snapshot.alerts.some((a) => a.severity === "critical");

  const updateSummary =
    snapshot.update.update_available && snapshot.update.latest_version
      ? `v${snapshot.update.latest_version} ready (${snapshot.update.state})`
      : `v${snapshot.update.current_version} · ${snapshot.update.state}`;

  const statusControls = (
    <div class="quiet-capsule-right">
      <span class="quiet-meta">
        Streams <strong class="mono">{snapshot.active_streams}</strong>
      </span>
      <button
        type="button"
        class="btn btn-ghost btn-sm mono"
        onClick={() => setSlotsOverride(!showSlots)}
        aria-expanded={showSlots}
      >
        Slots {healthyModules}/{snapshot.modules.length}
      </button>
      <span
        class="quiet-meta mono"
        title={snapshot.update.defer_reasons.join("; ") || undefined}
      >
        {updateSummary}
      </span>
    </div>
  );

  return (
    <div
      class="view-stack"
      data-cardo-view="hub"
      data-cardo-overall={snapshot.overall}
    >
      {error ? <InlineErrorBanner message={error} onRetry={onRetry} /> : null}

      {hasAlerts ? (
        <section
          class={`alert-banner${hasCritical ? " alert-banner-critical" : ""}`}
          aria-label="Active alerts"
        >
          <div class="alert-banner-head">
            <div class="quiet-capsule-left">
              <StatusDot
                tone={hasCritical ? "crit" : "warn"}
                label={`Overall: ${snapshot.overall}`}
              />
              <strong class="num">
                {snapshot.alerts.length} active alert
                {snapshot.alerts.length === 1 ? "" : "s"}
              </strong>
            </div>
            {statusControls}
          </div>

          <ul class="alert-list">
            {snapshot.alerts.map((alert) => (
              <li
                key={alert.id}
                class="alert-row"
                data-cardo-entity="alert"
                data-cardo-id={alert.id}
                data-cardo-severity={alert.severity}
              >
                <StatusDot
                  tone={severityTone(alert.severity)}
                  label={alert.severity}
                />
                <MetaText
                  tone={severityTone(alert.severity)}
                  mono
                  className="alert-source"
                >
                  {alert.source}
                </MetaText>
                <span class="alert-title">{alert.title}</span>
                <span class="alert-detail" title={alert.detail}>
                  {alert.detail}
                </span>
                <span class="alert-ts cell-sub mono num">
                  {formatRelativeTime(alert.ts)}
                </span>
              </li>
            ))}
          </ul>
        </section>
      ) : (
        <section class="quiet-capsule" aria-label="System status">
          <div class="quiet-capsule-left">
            <StatusDot
              tone={severityTone(snapshot.overall)}
              label={`Overall: ${snapshot.overall}`}
            />
            <span class="cell-primary">All systems nominal</span>
            {snapshot.dropped_events > 0 ? (
              <MetaText tone="warn" mono>
                · {snapshot.dropped_events} dropped pulses
              </MetaText>
            ) : null}
          </div>
          {statusControls}
        </section>
      )}

      {showSlots && snapshot.modules.length > 0 ? (
        <section class="slot-strip" aria-label="Bagua module slots">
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
                class="slot-chip"
                data-cardo-entity="module"
                data-cardo-id={mod.module_id}
                data-cardo-health={mod.health.status}
                title={`${mod.module_id} v${mod.version} (${reason})`}
              >
                <StatusDot tone={modTone} label={`Status: ${mod.health.status}`} />
                <span class="cell-primary">{slotLabel(mod.slot)}</span>
                <span class="mono">{mod.version}</span>
                {mod.inflight > 0 ? <span class="mono">· {mod.inflight}</span> : null}
              </div>
            );
          })}
        </section>
      ) : null}

      {snapshot.groups.length === 0 ? (
        <EmptyState text="No portal services configured in cardo.yaml." />
      ) : (
        snapshot.groups.map((group) => (
          <section key={group.id} class="section-block">
            <SectionHeader title={group.title} count={group.services.length} />
            <div class="portal-grid">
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
