import type { HubSnapshot, ModuleStatusView, PortalAccessBadge, PortalServiceView } from "../types/cardo.ts";

export interface HubSummary {
  healthyModules: number;
  totalModules: number;
  showSlots: boolean;
  hasAlerts: boolean;
  hasCritical: boolean;
  updateSummary: string;
  updateTitle: string | undefined;
}

const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const ACCESS_TONES: Record<PortalAccessBadge, "accent" | "ok" | "muted" | "crit"> = {
  local_loopback: "accent",
  tailnet_direct: "ok",
  cloudflare_public: "muted",
  offline: "crit",
};
const MODULE_TONES: Record<ModuleStatusView["health"]["status"], "ok" | "warn" | "crit"> = {
  healthy: "ok",
  degraded: "warn",
  unhealthy: "crit",
};

export function accessBadgeTone(badge: PortalAccessBadge): "accent" | "ok" | "muted" | "crit" {
  return ACCESS_TONES[badge];
}

export function moduleHealthTone(status: ModuleStatusView["health"]["status"]): "ok" | "warn" | "crit" {
  return MODULE_TONES[status];
}

export function safeServiceHref(url: string | null | undefined): string | null {
  if (typeof url !== "string" || CONTROL_CHAR_RE.test(url)) return null;
  const trimmed = url.trim();
  if (trimmed.length === 0) return null;
  if (trimmed.startsWith("/")) return trimmed.startsWith("//") || trimmed.startsWith("/\\") ? null : trimmed;
  try {
    const parsed = new URL(trimmed);
    return (parsed.protocol === "https:" || parsed.protocol === "http:") && parsed.hostname.length > 0 ? trimmed : null;
  } catch {
    return null;
  }
}

export function isServiceOffline(service: PortalServiceView): boolean {
  return service.access_badge === "offline" || safeServiceHref(service.url) === null;
}

export function deriveHubSummary(snapshot: HubSnapshot, slotsOverride: boolean | null): HubSummary {
  const totalModules = snapshot.modules.length;
  const healthyModules = snapshot.modules.filter((m) => m.health.status === "healthy").length;
  return {
    healthyModules,
    totalModules,
    showSlots: slotsOverride ?? healthyModules < totalModules,
    hasAlerts: snapshot.alerts.length > 0,
    hasCritical: snapshot.alerts.some((a) => a.severity === "critical"),
    updateSummary: snapshot.update.update_available && snapshot.update.latest_version
      ? `v${snapshot.update.latest_version} ready (${snapshot.update.state})`
      : `v${snapshot.update.current_version} · ${snapshot.update.state}`,
    updateTitle: snapshot.update.defer_reasons.join("; ") || undefined,
  };
}
