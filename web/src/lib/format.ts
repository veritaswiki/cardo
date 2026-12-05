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
  if (bytes == null || !Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kib = bytes / 1024;
  if (kib < 1024) return `${kib.toFixed(kib >= 100 ? 0 : 1)} KiB`;
  const mib = kib / 1024;
  if (mib < 1024) return `${mib.toFixed(mib >= 100 ? 0 : 1)} MiB`;
  return `${(mib / 1024).toFixed(2)} GiB`;
}

export function formatLatencyMs(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms) || ms < 0) return "—";
  const normalized = ms === 0 ? 0 : ms;
  if (normalized < 10) return `${normalized.toFixed(1)} ms`;
  if (normalized < 1000) return `${Math.round(normalized)} ms`;
  return `${(normalized / 1000).toFixed(2)} s`;
}

export function formatPct(val: number | null | undefined): string {
  if (val == null || !Number.isFinite(val)) return "—";
  const normalized = val === 0 ? 0 : val;
  const formatted = normalized.toFixed(1);
  return `${formatted === "-0.0" ? "0.0" : formatted}%`;
}

export function formatUptime(secs: number | null | undefined): string {
  if (secs == null || !Number.isFinite(secs)) return "—";
  const s = Math.max(0, Math.floor(secs));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  return d > 0 ? `${d}d ${h}h` : h > 0 ? `${h}h ${m}m` : `${m}m`;
}

export function formatContextWindow(tokens: number | null | undefined): string {
  if (tokens == null || !Number.isFinite(tokens) || tokens <= 0) return "—";
  if (tokens >= 1_000_000) {
    const m = tokens / 1_000_000;
    return `${m.toFixed(Number.isInteger(m) ? 0 : 1)}M`;
  }
  if (tokens >= 1_000) {
    const k = tokens / 1_000;
    return `${k.toFixed(Number.isInteger(k) ? 0 : 1)}k`;
  }
  return String(Math.round(tokens));
}

export function formatShortSha(sha: string | null | undefined): string {
  const trimmed = sha?.trim();
  return trimmed ? trimmed.slice(0, 10) : "—";
}

const pad2 = (n: number) => String(n).padStart(2, "0");

export function formatTimestampShort(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}.${String(d.getMilliseconds()).padStart(3, "0")}`;
}

export function formatRelativeTime(iso: string, nowMs = Date.now()): string {
  if (!Number.isFinite(nowMs)) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const sec = Math.round((nowMs - d.getTime()) / 1000);
  if (sec < 0) return "just now";
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.floor(min / 60);
  return hr < 24 ? `${hr}h ago` : `${Math.floor(hr / 24)}d ago`;
}

const ACCESS_LABELS: Record<PortalAccessBadge, string> = {
  local_loopback: "Local",
  tailnet_direct: "Tailnet",
  cloudflare_public: "Cloudflare",
  offline: "Offline",
};
export const accessBadgeLabel = (b: PortalAccessBadge): string => ACCESS_LABELS[b];

const EXPOSURE_LABELS: Record<ExposureKind, string> = {
  cloudflare_public: "Cloudflare",
  tailscale_funnel: "TS Funnel",
  tailnet_only: "Tailnet",
  loopback: "Loopback",
  lan: "LAN",
};
export const exposureLabel = (e: ExposureKind): string => EXPOSURE_LABELS[e];

const STREAM_KIND_LABELS: Record<StreamKind, string> = {
  gateway_pulse: "pulse",
  probe_log: "probe",
  systemd_log: "systemd",
  file_log: "file",
  audit_event: "audit",
};
export const streamKindLabel = (k: StreamKind): string => STREAM_KIND_LABELS[k];

const SLOT_LABELS: Record<SlotKind, string> = {
  identity: "Identity",
  vault_ref: "VaultRef",
  ingress: "Ingress",
  mesh: "Mesh",
  ai_pipe: "AiPipe",
  portal: "Portal",
  ledger: "Ledger",
  control_mcp: "ControlMcp",
};
export const slotLabel = (s: SlotKind): string => SLOT_LABELS[s];

const SEVERITY_TONES: Record<Severity, "ok" | "warn" | "crit" | "muted"> = {
  ok: "ok",
  warn: "warn",
  critical: "crit",
  unknown: "muted",
};
export const severityTone = (s: Severity): "ok" | "warn" | "crit" | "muted" =>
  SEVERITY_TONES[s];

const HEALTH_TONES: Record<HealthStatus, "ok" | "warn" | "crit" | "muted"> = {
  healthy: "ok",
  degraded: "warn",
  unhealthy: "crit",
  unknown: "muted",
};
export const healthTone = (h: HealthStatus): "ok" | "warn" | "crit" | "muted" =>
  HEALTH_TONES[h];

const ERROR_CLASS_TONES: Record<
  ErrorClass,
  "ok" | "warn" | "crit" | "accent" | "muted"
> = {
  none: "muted",
  policy_blocked: "crit",
  auth_denied: "crit",
  config_invalid: "crit",
  internal: "crit",
  bad_header: "warn",
  upstream_timeout: "warn",
  upstream_error: "warn",
  rate_limited: "warn",
  budget_exceeded: "warn",
  truncated: "accent",
};
export const errorClassTone = (
  c: ErrorClass,
): "ok" | "warn" | "crit" | "accent" | "muted" => ERROR_CLASS_TONES[c];

export function formatDiffValue(val: unknown): string {
  if (val === null) return "null";
  if (val === undefined) return "undefined";
  if (typeof val !== "object") return String(val);
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}
