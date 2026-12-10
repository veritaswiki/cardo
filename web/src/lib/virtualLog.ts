import type { LogEntry } from "../types/cardo.ts";
import { formatLatencyMs } from "./format.ts";

export const VIRTUAL_LOG_ROW_HEIGHT = 54;
export const VIRTUAL_LOG_ROW_HEIGHT_MOBILE = 92;
export const VIRTUAL_LOG_OVERSCAN = 6;

export interface VirtualWindow {
  startIndex: number;
  endIndex: number;
  offsetY: number;
  totalHeight: number;
  visibleCount: number;
}

export interface OptimisticLogFilter {
  sourceFilter: string;
  onlyErrors: boolean;
  keyword: string;
}

export function computeVirtualWindow(params: {
  totalCount: number;
  rowHeight: number;
  viewportHeight: number;
  scrollTop: number;
  overscan?: number;
}): VirtualWindow {
  const safeCount = Number.isFinite(params.totalCount) && params.totalCount > 0 ? Math.floor(params.totalCount) : 0;
  const safeRowHeight = Number.isFinite(params.rowHeight) && params.rowHeight > 0 ? params.rowHeight : 0;
  if (safeCount === 0 || safeRowHeight === 0) {
    return { startIndex: 0, endIndex: 0, offsetY: 0, totalHeight: 0, visibleCount: 0 };
  }
  const totalHeight = safeCount * safeRowHeight;
  const safeViewport = Number.isFinite(params.viewportHeight) && params.viewportHeight > 0
    ? Math.max(safeRowHeight, params.viewportHeight)
    : safeRowHeight;
  const rawOverscan = params.overscan ?? VIRTUAL_LOG_OVERSCAN;
  const safeOverscan = Number.isFinite(rawOverscan) && rawOverscan > 0 ? Math.floor(rawOverscan) : 0;
  const maxScroll = Math.max(0, totalHeight - safeViewport);
  const clampedScroll = Number.isFinite(params.scrollTop) ? Math.min(maxScroll, Math.max(0, params.scrollTop)) : 0;
  const firstVisible = Math.floor(clampedScroll / safeRowHeight);
  const visibleSpan = Math.ceil(safeViewport / safeRowHeight);
  const startIndex = Math.max(0, firstVisible - safeOverscan);
  const endIndex = Math.min(safeCount, firstVisible + visibleSpan + safeOverscan);
  return {
    startIndex,
    endIndex,
    offsetY: startIndex * safeRowHeight,
    totalHeight,
    visibleCount: Math.max(0, endIndex - startIndex),
  };
}

export function filterLogEntriesOptimistic(entries: readonly LogEntry[], filter: OptimisticLogFilter): LogEntry[] {
  const needle = filter.keyword.trim().toLowerCase();
  const kindTarget = filter.sourceFilter.startsWith("kind:") ? filter.sourceFilter.slice(5) : null;
  const sourceTarget = filter.sourceFilter.startsWith("source:") ? filter.sourceFilter.slice(7) : null;
  if (!kindTarget && !sourceTarget && !filter.onlyErrors && !needle) return [...entries];
  return entries.filter((entry) => {
    if (kindTarget && entry.kind !== kindTarget) return false;
    if (sourceTarget && entry.source !== sourceTarget) return false;
    if (filter.onlyErrors) {
      const isErr = entry.severity === "warn" || entry.severity === "critical" || entry.err_class !== "none" || (entry.status !== null && entry.status >= 400);
      if (!isErr) return false;
    }
    if (needle) {
      const haystack = `${entry.message} ${entry.source} ${entry.req_id ?? ""} ${entry.node_id ?? ""} ${entry.service ?? ""} ${entry.err_class} ${entry.status ?? ""}`.toLowerCase();
      if (!haystack.includes(needle)) return false;
    }
    return true;
  });
}

export function statusTone(status: number): "ok" | "warn" | "crit" | "muted" {
  if (!Number.isFinite(status)) return "muted";
  if (status >= 500) return "crit";
  if (status >= 400) return "warn";
  return status >= 200 && status < 300 ? "ok" : "muted";
}

export function formatLogLatency(entry: Pick<LogEntry, "ttft_ms" | "total_ms">): string {
  const parts: string[] = [];
  if (entry.ttft_ms !== null && Number.isFinite(entry.ttft_ms)) parts.push(`ttft ${formatLatencyMs(entry.ttft_ms)}`);
  if (entry.total_ms !== null && Number.isFinite(entry.total_ms)) parts.push(formatLatencyMs(entry.total_ms));
  return parts.join(" · ");
}

export function logEntryKey(entry: LogEntry, absIdx: number): string | number {
  return entry.id ?? `${entry.ts}-${entry.req_id ?? ""}-${absIdx}`;
}
