import type {
  ErrorClass,
  ExposureKind,
  HealthStatus,
  PortalAccessBadge,
  Severity,
  SlotKind,
  StreamKind,
} from "../types/cardo.ts";

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) {
    return "—";
  }
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kib = bytes / 1024;
  if (kib < 1024) return `${kib >= 100 ? kib.toFixed(0) : kib.toFixed(1)} KiB`;
  const mib = kib / 1024;
  if (mib < 1024) return `${mib >= 100 ? mib.toFixed(0) : mib.toFixed(1)} MiB`;
  const gib = mib / 1024;
  return `${gib.toFixed(2)} GiB`;
}

export function formatLatencyMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "—";
  if (ms < 10) return `${ms.toFixed(1)} ms`;
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function formatPct(val: number | null | undefined): string {
  if (val === null || val === undefined || !Number.isFinite(val)) return "—";
  return `${val.toFixed(1)}%`;
}

export function formatUptime(secs: number | null | undefined): string {
  if (secs === null || secs === undefined || !Number.isFinite(secs)) return "—";
  const s = Math.max(0, Math.floor(secs));
  const days = Math.floor(s / 86400);
  const hours = Math.floor((s % 86400) / 3600);
  const mins = Math.floor((s % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

export function formatContextWindow(tokens: number): string {
  if (!Number.isFinite(tokens) || tokens <= 0) return "—";
  if (tokens >= 1_000_000) {
    const m = tokens / 1_000_000;
    return `${Number.isInteger(m) ? m.toFixed(0) : m.toFixed(1)}M`;
  }
  if (tokens >= 1_000) {
    const k = tokens / 1_000;
    return `${Number.isInteger(k) ? k.toFixed(0) : k.toFixed(1)}k`;
  }
  return String(tokens);
}

export function formatShortSha(sha: string | null | undefined): string {
  if (!sha) return "—";
  return sha.slice(0, 10);
}

export function formatTimestampShort(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const hh = String(date.getHours()).padStart(2, "0");
  const mm = String(date.getMinutes()).padStart(2, "0");
  const ss = String(date.getSeconds()).padStart(2, "0");
  const ms = String(date.getMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function formatRelativeTime(
  iso: string,
  nowMs: number = Date.now(),
): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const diffSec = Math.round((nowMs - date.getTime()) / 1000);
  if (diffSec < 0) return "just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return `${Math.floor(diffHr / 24)}d ago`;
}

export function accessBadgeLabel(badge: PortalAccessBadge): string {
  switch (badge) {
    case "local_loopback":
      return "Local";
    case "tailnet_direct":
      return "Tailnet";
    case "cloudflare_public":
      return "Cloudflare";
    case "offline":
      return "Offline";
  }
}

export function exposureLabel(exposure: ExposureKind): string {
  switch (exposure) {
    case "cloudflare_public":
      return "Cloudflare";
    case "tailscale_funnel":
      return "TS Funnel";
    case "tailnet_only":
      return "Tailnet";
    case "loopback":
      return "Loopback";
    case "lan":
      return "LAN";
  }
}

export function streamKindLabel(kind: StreamKind): string {
  switch (kind) {
    case "gateway_pulse":
      return "pulse";
    case "probe_log":
      return "probe";
    case "systemd_log":
      return "systemd";
    case "file_log":
      return "file";
    case "audit_event":
      return "audit";
  }
}

export function slotLabel(slot: SlotKind): string {
  switch (slot) {
    case "identity":
      return "Identity";
    case "vault_ref":
      return "VaultRef";
    case "ingress":
      return "Ingress";
    case "mesh":
      return "Mesh";
    case "ai_pipe":
      return "AiPipe";
    case "portal":
      return "Portal";
    case "ledger":
      return "Ledger";
    case "control_mcp":
      return "ControlMcp";
  }
}

export function severityTone(severity: Severity): "ok" | "warn" | "crit" | "muted" {
  switch (severity) {
    case "ok":
      return "ok";
    case "warn":
      return "warn";
    case "critical":
      return "crit";
    case "unknown":
      return "muted";
  }
}

export function healthTone(health: HealthStatus): "ok" | "warn" | "crit" | "muted" {
  switch (health) {
    case "healthy":
      return "ok";
    case "degraded":
      return "warn";
    case "unhealthy":
      return "crit";
    case "unknown":
      return "muted";
  }
}

export function errorClassTone(
  errClass: ErrorClass,
): "ok" | "warn" | "crit" | "accent" | "muted" {
  switch (errClass) {
    case "none":
      return "muted";
    case "policy_blocked":
    case "auth_denied":
    case "config_invalid":
    case "internal":
      return "crit";
    case "bad_header":
    case "upstream_timeout":
    case "upstream_error":
    case "rate_limited":
    case "budget_exceeded":
      return "warn";
    case "truncated":
      return "accent";
  }
}

export function formatDiffValue(val: unknown): string {
  if (val === null) return "null";
  if (val === undefined) return "undefined";
  if (typeof val === "string") return val;
  if (typeof val === "number" || typeof val === "boolean") return String(val);
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}
