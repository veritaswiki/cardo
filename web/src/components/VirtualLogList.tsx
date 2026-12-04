import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import {
  errorClassTone,
  formatBytes,
  formatLatencyMs,
  formatTimestampShort,
  severityTone,
  streamKindLabel,
} from "../lib/format.ts";
import type { LogEntry } from "../types/cardo.ts";
import { Badge, MetaText, StatusDot } from "./Primitives.tsx";

export const VIRTUAL_LOG_ROW_HEIGHT = 54;
export const VIRTUAL_LOG_ROW_HEIGHT_MOBILE = 92;
export const VIRTUAL_LOG_OVERSCAN = 6;
const MOBILE_LOG_MEDIA_QUERY = "(max-width: 768px)";
const DEFAULT_VIEWPORT_HEIGHT = 560;
const COLUMNS = [
  "Time",
  "Source / Node",
  "Kind",
  "Status / Class",
  "Timing / Bytes",
  "Redacted Message",
];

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

/**
 * Pure window calculation for fixed-height virtualized log rows.
 * Guarantees constant DOM node count regardless of stream length (500-5,000+ rows).
 */
export function computeVirtualWindow(params: {
  totalCount: number;
  rowHeight: number;
  viewportHeight: number;
  scrollTop: number;
  overscan?: number;
}): VirtualWindow {
  const {
    totalCount,
    rowHeight,
    viewportHeight,
    scrollTop,
    overscan = VIRTUAL_LOG_OVERSCAN,
  } = params;

  if (totalCount <= 0 || rowHeight <= 0) {
    return { startIndex: 0, endIndex: 0, offsetY: 0, totalHeight: 0, visibleCount: 0 };
  }

  const totalHeight = totalCount * rowHeight;
  const safeViewport = Math.max(rowHeight, viewportHeight);
  const maxScroll = Math.max(0, totalHeight - safeViewport);
  const clampedScroll = Math.min(maxScroll, Math.max(0, scrollTop));

  const firstVisible = Math.floor(clampedScroll / rowHeight);
  const visibleSpan = Math.ceil(safeViewport / rowHeight);
  const startIndex = Math.max(0, firstVisible - overscan);
  const endIndex = Math.min(totalCount, firstVisible + visibleSpan + overscan);

  return {
    startIndex,
    endIndex,
    offsetY: startIndex * rowHeight,
    totalHeight,
    visibleCount: Math.max(0, endIndex - startIndex),
  };
}

/**
 * Instant client-side optimistic filter pre-pass while debounced server query refreshes.
 */
export function filterLogEntriesOptimistic(
  entries: readonly LogEntry[],
  filter: OptimisticLogFilter,
): LogEntry[] {
  const needle = filter.keyword.trim().toLowerCase();
  const kindTarget = filter.sourceFilter.startsWith("kind:")
    ? filter.sourceFilter.slice(5)
    : null;
  const sourceTarget = filter.sourceFilter.startsWith("source:")
    ? filter.sourceFilter.slice(7)
    : null;

  if (!kindTarget && !sourceTarget && !filter.onlyErrors && !needle) {
    return [...entries];
  }

  return entries.filter((entry) => {
    if (kindTarget && entry.kind !== kindTarget) return false;
    if (sourceTarget && entry.source !== sourceTarget) return false;
    if (filter.onlyErrors) {
      const isErr =
        entry.severity === "warn" ||
        entry.severity === "critical" ||
        entry.err_class !== "none" ||
        (entry.status !== null && entry.status >= 400);
      if (!isErr) return false;
    }
    if (needle) {
      const haystack = `${entry.message} ${entry.source} ${entry.req_id ?? ""} ${entry.node_id ?? ""} ${entry.service ?? ""} ${entry.err_class} ${entry.status ?? ""}`.toLowerCase();
      if (!haystack.includes(needle)) return false;
    }
    return true;
  });
}

function statusTone(status: number): "ok" | "warn" | "crit" | "muted" {
  if (status >= 500) return "crit";
  if (status >= 400) return "warn";
  return status >= 200 && status < 300 ? "ok" : "muted";
}

function detectMobileViewport(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia(MOBILE_LOG_MEDIA_QUERY).matches;
}

export function VirtualLogList({
  entries,
  onSelectEntry,
}: {
  entries: readonly LogEntry[];
  onSelectEntry?: (entry: LogEntry) => void;
}) {
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const rafRef = useRef<number | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(DEFAULT_VIEWPORT_HEIGHT);
  const [isMobile, setIsMobile] = useState<boolean>(detectMobileViewport);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
      return undefined;
    }
    const mq = window.matchMedia(MOBILE_LOG_MEDIA_QUERY);
    const update = () => setIsMobile(mq.matches);
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);

  const rowHeight = isMobile ? VIRTUAL_LOG_ROW_HEIGHT_MOBILE : VIRTUAL_LOG_ROW_HEIGHT;

  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return undefined;
    const measure = () => {
      if (el.clientHeight > 0) setViewportHeight(el.clientHeight);
    };
    measure();
    if (typeof ResizeObserver === "undefined") return undefined;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    return () => {
      if (rafRef.current !== null) window.cancelAnimationFrame(rafRef.current);
    };
  }, []);

  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;
    const maxScroll = Math.max(0, entries.length * rowHeight - viewportHeight);
    if (el.scrollTop > maxScroll) {
      el.scrollTop = maxScroll;
      setScrollTop(maxScroll);
    }
  }, [entries.length, viewportHeight, rowHeight]);

  const handleScroll = useCallback(() => {
    if (rafRef.current !== null) return;
    rafRef.current = window.requestAnimationFrame(() => {
      rafRef.current = null;
      if (viewportRef.current) setScrollTop(viewportRef.current.scrollTop);
    });
  }, []);

  const win = computeVirtualWindow({
    totalCount: entries.length,
    rowHeight,
    viewportHeight,
    scrollTop,
  });

  return (
    <div
      class="table-surface vlog-surface"
      role="table"
      aria-label="Redacted log stream"
      aria-rowcount={entries.length}
    >
      <div class="vlog-header" role="row">
        {COLUMNS.map((c) => (
          <div key={c} role="columnheader">
            {c}
          </div>
        ))}
      </div>

      <div
        ref={viewportRef}
        class="vlog-viewport"
        role="rowgroup"
        onScroll={handleScroll}
      >
        <div class="vlog-spacer" style={{ height: `${win.totalHeight}px` }}>
          <div
            class="vlog-slice"
            style={{ transform: `translate3d(0, ${win.offsetY}px, 0)` }}
          >
            {entries.slice(win.startIndex, win.endIndex).map((entry, idx) => {
              const absIdx = win.startIndex + idx;
              const tone = severityTone(entry.severity);
              const meta = [entry.node_id, entry.service].filter(Boolean).join(" · ");

              return (
                <div
                  key={entry.id ?? `${entry.ts}-${entry.req_id ?? absIdx}`}
                  class={`vlog-row${onSelectEntry ? " vlog-row-clickable" : ""}${tone === "crit" ? " log-row-crit" : tone === "warn" ? " log-row-warn" : ""}`}
                  role="row"
                  tabIndex={onSelectEntry ? 0 : undefined}
                  aria-rowindex={absIdx + 1}
                  data-cardo-entity="log"
                  data-cardo-id={String(entry.id ?? entry.req_id ?? absIdx)}
                  data-cardo-severity={entry.severity}
                  data-cardo-err-class={entry.err_class}
                  onClick={onSelectEntry ? () => onSelectEntry(entry) : undefined}
                  onKeyDown={
                    onSelectEntry
                      ? (e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            onSelectEntry(entry);
                          }
                        }
                      : undefined
                  }
                >
                  <div class="vlog-cell vlog-cell-time num" role="cell" title={entry.ts}>
                    {formatTimestampShort(entry.ts)}
                  </div>

                  <div class="vlog-cell vlog-cell-source" role="cell">
                    <div class="cell-stack">
                      <div class="cell-inline">
                        <StatusDot tone={tone} label={`Severity: ${entry.severity}`} />
                        <span class="cell-primary vlog-truncate">{entry.source}</span>
                      </div>
                      {meta ? <span class="cell-sub vlog-truncate">{meta}</span> : null}
                    </div>
                  </div>

                  <div class="vlog-cell vlog-cell-kind" role="cell">
                    <MetaText tone="muted" mono>
                      {streamKindLabel(entry.kind)}
                    </MetaText>
                  </div>

                  <div class="vlog-cell vlog-cell-status" role="cell">
                    <div class="vlog-status">
                      {entry.status !== null ? (
                        <Badge tone={statusTone(entry.status)} mono>
                          {entry.status}
                        </Badge>
                      ) : null}
                      {entry.err_class !== "none" ? (
                        <Badge tone={errorClassTone(entry.err_class)} mono>
                          {entry.err_class}
                        </Badge>
                      ) : entry.status === null ? (
                        <span class="cell-sub">—</span>
                      ) : null}
                    </div>
                  </div>

                  <div class="vlog-cell vlog-cell-metrics num" role="cell">
                    {entry.ttft_ms !== null ||
                    entry.total_ms !== null ||
                    entry.bytes !== null ? (
                      <div class="log-metrics">
                        {entry.ttft_ms !== null || entry.total_ms !== null ? (
                          <span class="vlog-truncate">
                            {entry.ttft_ms !== null
                              ? `ttft ${formatLatencyMs(entry.ttft_ms)}`
                              : ""}
                            {entry.ttft_ms !== null && entry.total_ms !== null
                              ? " · "
                              : ""}
                            {entry.total_ms !== null
                              ? formatLatencyMs(entry.total_ms)
                              : ""}
                          </span>
                        ) : null}
                        {entry.bytes !== null ? (
                          <span class="cell-sub vlog-truncate">
                            {formatBytes(entry.bytes)}
                          </span>
                        ) : null}
                      </div>
                    ) : (
                      <span class="cell-sub">—</span>
                    )}
                  </div>

                  <div
                    class="vlog-cell vlog-cell-msg log-msg"
                    role="cell"
                    title={
                      entry.req_id ? `${entry.message} [${entry.req_id}]` : entry.message
                    }
                  >
                    <span class="log-msg-clamp">
                      {entry.message}
                      {entry.req_id ? (
                        <span class="cell-sub"> [{entry.req_id}]</span>
                      ) : null}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}
