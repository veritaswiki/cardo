import { describe, expect, it } from "vitest";
import * as VirtualLogListModule from "../src/components/VirtualLogList.tsx";
import {
  VIRTUAL_LOG_OVERSCAN,
  VIRTUAL_LOG_ROW_HEIGHT,
  VIRTUAL_LOG_ROW_HEIGHT_MOBILE,
  computeVirtualWindow,
  filterLogEntriesOptimistic,
  formatLogLatency,
  logEntryKey,
  statusTone,
} from "../src/lib/virtualLog.ts";
import type { LogEntry } from "../src/types/cardo.ts";

function makeEntry(overrides: Partial<LogEntry> = {}): LogEntry {
  return {
    id: 1,
    ts: "2026-12-10T14:00:00.000Z",
    source: "edge-proxy",
    kind: "ai_pipe",
    severity: "info",
    service: "gateway",
    node_id: "node-01",
    req_id: "req-abc123",
    status: 200,
    ttft_ms: 12,
    total_ms: 42,
    bytes: 1024,
    err_class: "none",
    message: "GET /healthz ok",
    ...overrides,
  } as LogEntry;
}

describe("VirtualLogList public re-exports", () => {
  it("preserves 100% API compatibility from VirtualLogList.tsx", () => {
    expect(VirtualLogListModule.VIRTUAL_LOG_ROW_HEIGHT).toBe(
      VIRTUAL_LOG_ROW_HEIGHT,
    );
    expect(VirtualLogListModule.VIRTUAL_LOG_ROW_HEIGHT_MOBILE).toBe(
      VIRTUAL_LOG_ROW_HEIGHT_MOBILE,
    );
    expect(VirtualLogListModule.VIRTUAL_LOG_OVERSCAN).toBe(
      VIRTUAL_LOG_OVERSCAN,
    );
    expect(VirtualLogListModule.computeVirtualWindow).toBe(
      computeVirtualWindow,
    );
    expect(VirtualLogListModule.filterLogEntriesOptimistic).toBe(
      filterLogEntriesOptimistic,
    );
    expect(typeof VirtualLogListModule.VirtualLogList).toBe("function");
  });
});

describe("computeVirtualWindow", () => {
  it("satisfies core invariants across row counts, scroll positions, and overscan", () => {
    const counts = [0, 1, 10, 500, 10_000];
    const overscans = [0, 6, 100];
    const rowHeights = [VIRTUAL_LOG_ROW_HEIGHT, VIRTUAL_LOG_ROW_HEIGHT_MOBILE];
    const viewportHeight = 560;

    for (const totalCount of counts) {
      for (const rowHeight of rowHeights) {
        for (const overscan of overscans) {
          const totalHeight = totalCount * rowHeight;
          for (const scrollTop of [
            0,
            rowHeight,
            Math.floor(totalHeight / 2),
            totalHeight + 5000,
          ]) {
            const win = computeVirtualWindow({
              totalCount,
              rowHeight,
              viewportHeight,
              scrollTop,
              overscan,
            });
            expect(win.startIndex).toBeGreaterThanOrEqual(0);
            expect(win.endIndex).toBeGreaterThanOrEqual(win.startIndex);
            expect(win.endIndex).toBeLessThanOrEqual(totalCount);
            expect(win.offsetY).toBe(win.startIndex * rowHeight);
            expect(win.totalHeight).toBe(totalCount * rowHeight);
            expect(win.visibleCount).toBe(win.endIndex - win.startIndex);
          }
        }
      }
    }
  });

  it("guards against NaN, Infinity, negative, and fractional inputs", () => {
    for (const bad of [
      0,
      -54,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
    ]) {
      expect(
        computeVirtualWindow({
          totalCount: 100,
          rowHeight: bad,
          viewportHeight: 400,
          scrollTop: 0,
        }),
      ).toEqual({
        startIndex: 0,
        endIndex: 0,
        offsetY: 0,
        totalHeight: 0,
        visibleCount: 0,
      });
      expect(
        computeVirtualWindow({
          totalCount: bad,
          rowHeight: 54,
          viewportHeight: 400,
          scrollTop: 0,
        }),
      ).toEqual({
        startIndex: 0,
        endIndex: 0,
        offsetY: 0,
        totalHeight: 0,
        visibleCount: 0,
      });
    }

    const fractional = computeVirtualWindow({
      totalCount: 9.9,
      rowHeight: 50,
      viewportHeight: 200,
      scrollTop: 0,
      overscan: 2.7,
    });
    expect(fractional).toEqual({
      startIndex: 0,
      endIndex: 6,
      offsetY: 0,
      totalHeight: 450,
      visibleCount: 6,
    });

    const badScrollViewport = computeVirtualWindow({
      totalCount: 100,
      rowHeight: 50,
      viewportHeight: Number.NaN,
      scrollTop: Number.POSITIVE_INFINITY,
      overscan: -5,
    });
    expect(badScrollViewport).toEqual({
      startIndex: 0,
      endIndex: 1,
      offsetY: 0,
      totalHeight: 5000,
      visibleCount: 1,
    });
  });
});

describe("filterLogEntriesOptimistic", () => {
  const sample: LogEntry[] = [
    makeEntry({
      id: 1,
      source: "edge-proxy",
      kind: "ai_pipe",
      severity: "info",
      status: 200,
      err_class: "none",
      req_id: "r-200",
      message: "request ok",
    }),
    makeEntry({
      id: 2,
      source: "auth-api",
      kind: "systemd",
      severity: "warn",
      status: 200,
      err_class: "none",
      req_id: "r-warn",
      message: "token near expiry",
    }),
    makeEntry({
      id: 3,
      source: "billing-svc",
      kind: "probe",
      severity: "info",
      status: null,
      err_class: "timeout",
      req_id: "r-errclass",
      message: "upstream deadline",
    }),
    makeEntry({
      id: 4,
      source: "edge-proxy",
      kind: "ai_pipe",
      severity: "info",
      status: 503,
      err_class: "upstream_5xx",
      req_id: "r-503",
      message: "backend unavailable",
    }),
  ];

  it("returns fresh shallow copy when unfiltered or prefix is empty", () => {
    const all = filterLogEntriesOptimistic(sample, {
      sourceFilter: "all",
      onlyErrors: false,
      keyword: "   ",
    });
    expect(all).toEqual(sample);
    expect(all).not.toBe(sample);
    expect(
      filterLogEntriesOptimistic(sample, {
        sourceFilter: "kind:",
        onlyErrors: false,
        keyword: "",
      }),
    ).toEqual(sample);
    expect(
      filterLogEntriesOptimistic(sample, {
        sourceFilter: "source:",
        onlyErrors: false,
        keyword: "",
      }),
    ).toEqual(sample);
  });

  it("filters by kind, source, onlyErrors, and case-insensitive keyword", () => {
    expect(
      filterLogEntriesOptimistic(sample, {
        sourceFilter: "kind:systemd",
        onlyErrors: false,
        keyword: "",
      }).map((e) => e.req_id),
    ).toEqual(["r-warn"]);

    expect(
      filterLogEntriesOptimistic(sample, {
        sourceFilter: "source:edge-proxy",
        onlyErrors: true,
        keyword: "BACKEND",
      }).map((e) => e.req_id),
    ).toEqual(["r-503"]);

    expect(
      filterLogEntriesOptimistic(sample, {
        sourceFilter: "all",
        onlyErrors: true,
        keyword: "",
      }).map((e) => e.req_id),
    ).toEqual(["r-warn", "r-errclass", "r-503"]);
  });
});

describe("virtualLog helpers", () => {
  it("maps HTTP status tones and guards non-finite numbers", () => {
    expect(statusTone(503)).toBe("crit");
    expect(statusTone(404)).toBe("warn");
    expect(statusTone(204)).toBe("ok");
    expect(statusTone(302)).toBe("muted");
    expect(statusTone(Number.NaN)).toBe("muted");
  });

  it("formats latency and builds collision-free fallback keys", () => {
    expect(formatLogLatency({ ttft_ms: 10, total_ms: 50 })).toContain("·");
    expect(formatLogLatency({ ttft_ms: null, total_ms: null })).toBe("");
    expect(
      formatLogLatency({ ttft_ms: Number.NaN, total_ms: Number.POSITIVE_INFINITY }),
    ).toBe("");

    const noId = makeEntry({ id: undefined as unknown as number, req_id: "same" });
    expect(logEntryKey(noId, 0)).not.toBe(logEntryKey(noId, 1));
    expect(logEntryKey(makeEntry({ id: 42 }), 0)).toBe(42);
  });
});
