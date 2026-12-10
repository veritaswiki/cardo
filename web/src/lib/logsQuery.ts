import { CACHE_KEYS } from "../api/client.ts";
import type {
  LogQueryParams,
  LogsResponse,
  StreamKind,
} from "../types/cardo.ts";

const DEFAULT_LOG_LIMIT = 200;
const MAX_LOG_LIMIT = 1000;

export const STREAM_KIND_OPTIONS: ReadonlyArray<{
  readonly value: StreamKind;
  readonly label: string;
}> = [
  { value: "gateway_pulse", label: "Gateway Pulse" },
  { value: "probe_log", label: "Node Probe" },
  { value: "systemd_log", label: "Systemd Service" },
  { value: "file_log", label: "File Log" },
  { value: "audit_event", label: "Audit Event" },
];

export const VALID_STREAM_KINDS: ReadonlySet<StreamKind> = new Set(
  STREAM_KIND_OPTIONS.map((opt) => opt.value),
);

function normalizeLogLimit(limit?: number): number {
  if (limit === undefined || !Number.isFinite(limit) || limit <= 0) {
    return DEFAULT_LOG_LIMIT;
  }
  return Math.max(1, Math.min(Math.floor(limit), MAX_LOG_LIMIT));
}

export function buildLogQueryParams(
  sourceFilter: string,
  onlyErrors: boolean,
  keyword: string,
  limit?: number,
): LogQueryParams {
  const trimmedKeyword = keyword.trim();
  const query: LogQueryParams = {
    only_errors: onlyErrors,
    keyword: trimmedKeyword || undefined,
    limit: normalizeLogLimit(limit),
  };

  if (sourceFilter.startsWith("kind:")) {
    const rawKind = sourceFilter.slice(5).trim();
    if (VALID_STREAM_KINDS.has(rawKind as StreamKind)) {
      query.kind = rawKind as StreamKind;
    }
  } else if (sourceFilter.startsWith("source:")) {
    const rawSource = sourceFilter.slice(7).trim();
    if (rawSource.length > 0) {
      query.source = rawSource;
    }
  }

  return query;
}

export function buildLogsCacheKey(
  sourceFilter: string,
  onlyErrors: boolean,
  keyword: string,
): string {
  return `${CACHE_KEYS.logsPrefix}${sourceFilter}|${onlyErrors ? 1 : 0}|${keyword.trim()}`;
}

export function formatMatchedCount(
  displayedCount: number,
  response: Pick<LogsResponse, "total_matched" | "truncated"> | null | undefined,
): string | undefined {
  if (!response) {
    return undefined;
  }
  return `${displayedCount} / ${response.total_matched} matched${response.truncated ? " (truncated)" : ""}`;
}

export function hasActiveLogFilters(
  sourceFilter: string,
  onlyErrors: boolean,
  keywordInput: string,
): boolean {
  return (
    sourceFilter !== "all" || onlyErrors || keywordInput.trim().length > 0
  );
}
