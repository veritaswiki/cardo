import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { beforeEach, describe, expect, it } from "vitest";
import {
  filterPaletteCommands,
  isEditableTarget,
  resolveFocusTrapTarget,
  stepActivePaletteIndex,
  type PaletteItem,
} from "../src/components/CommandPalette.tsx";
import {
  VIRTUAL_LOG_ROW_HEIGHT,
  computeVirtualWindow,
  filterLogEntriesOptimistic,
} from "../src/components/VirtualLogList.tsx";
import {
  getCachedResource,
  invalidateResourceCache,
  prefetchResource,
  setCachedResource,
} from "../src/lib/useResource.ts";
import type { LogEntry } from "../src/types/cardo.ts";

describe("useResource SWR cache and hover prefetch", () => {
  beforeEach(() => {
    invalidateResourceCache();
  });

  it("stores, reads, expires by maxAgeMs, and invalidates by exact key, prefix, or all", () => {
    setCachedResource("cardo:hub", { version: "0.1.0" }, 1000);
    setCachedResource("cardo:logs:all|0|", { count: 10 }, 1000);
    setCachedResource("cardo:logs:kind:gateway_pulse|1|", { count: 2 }, 1000);

    expect(getCachedResource("cardo:hub", 5000, 4000)?.data).toEqual({
      version: "0.1.0",
    });
    expect(getCachedResource("cardo:hub", 2000, 4000)).toBeNull();

    invalidateResourceCache("cardo:logs:*");
    expect(getCachedResource("cardo:logs:all|0|")).toBeNull();
    expect(getCachedResource("cardo:logs:kind:gateway_pulse|1|")).toBeNull();
    expect(getCachedResource("cardo:hub")).not.toBeNull();

    invalidateResourceCache("cardo:hub");
    expect(getCachedResource("cardo:hub")).toBeNull();

    setCachedResource("cardo:network", { ok: true }, 1000);
    invalidateResourceCache();
    expect(getCachedResource("cardo:network")).toBeNull();
  });

  it("deduplicates concurrent prefetches, respects staleMs, and swallows network errors safely", async () => {
    let calls = 0;
    const deferred: { resolve?: (value: { nodes: number }) => void } = {};
    const fetcher = () => {
      calls += 1;
      return new Promise<{ nodes: number }>((resolve) => {
        deferred.resolve = resolve;
      });
    };

    const p1 = prefetchResource("cardo:network", fetcher, { staleMs: 5000 });
    const p2 = prefetchResource("cardo:network", fetcher, { staleMs: 5000 });
    expect(calls).toBe(1);

    deferred.resolve?.({ nodes: 4 });
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1).toEqual({ nodes: 4 });
    expect(r2).toEqual({ nodes: 4 });

    // Fresh cache hit skips fetcher completely.
    const r3 = await prefetchResource("cardo:network", fetcher, { staleMs: 60_000 });
    expect(r3).toEqual({ nodes: 4 });
    expect(calls).toBe(1);

    // Failed prefetch never rejects.
    const failed = await prefetchResource("cardo:broken", async () => {
      throw new Error("offline");
    });
    expect(failed).toBeNull();
    expect(getCachedResource("cardo:broken")).toBeNull();
  });
});

describe("VirtualLogList window calculation and optimistic filter pre-pass", () => {
  it("keeps DOM window constant and clamped across 0 to 5,000 log entries", () => {
    expect(
      computeVirtualWindow({
        totalCount: 0,
        rowHeight: VIRTUAL_LOG_ROW_HEIGHT,
        viewportHeight: 560,
        scrollTop: 0,
      }),
    ).toEqual({
      startIndex: 0,
      endIndex: 0,
      offsetY: 0,
      totalHeight: 0,
      visibleCount: 0,
    });

    const topWin = computeVirtualWindow({
      totalCount: 5000,
      rowHeight: VIRTUAL_LOG_ROW_HEIGHT,
      viewportHeight: 560,
      scrollTop: -40,
      overscan: 6,
    });
    expect(topWin.startIndex).toBe(0);
    expect(topWin.offsetY).toBe(0);
    expect(topWin.totalHeight).toBe(5000 * VIRTUAL_LOG_ROW_HEIGHT);
    expect(topWin.visibleCount).toBeLessThanOrEqual(24);

    const midWin = computeVirtualWindow({
      totalCount: 5000,
      rowHeight: VIRTUAL_LOG_ROW_HEIGHT,
      viewportHeight: 560,
      scrollTop: 2500 * VIRTUAL_LOG_ROW_HEIGHT,
      overscan: 6,
    });
    expect(midWin.startIndex).toBe(2494);
    expect(midWin.endIndex).toBe(2517);
    expect(midWin.offsetY).toBe(2494 * VIRTUAL_LOG_ROW_HEIGHT);
    expect(midWin.visibleCount).toBe(23);

    const bottomWin = computeVirtualWindow({
      totalCount: 5000,
      rowHeight: VIRTUAL_LOG_ROW_HEIGHT,
      viewportHeight: 560,
      scrollTop: 999_999,
      overscan: 6,
    });
    expect(bottomWin.endIndex).toBe(5000);
    expect(bottomWin.startIndex).toBeGreaterThan(4970);
    expect(bottomWin.visibleCount).toBeLessThanOrEqual(24);
  });

  it("filters log entries instantly by source, stream kind, error status, and keyword", () => {
    const sample: LogEntry[] = [
      {
        id: 1,
        ts: "2026-12-03T14:50:00Z",
        req_id: "req-101",
        source: "ai_pipe",
        node_id: "hub-main",
        service: "cardo",
        kind: "gateway_pulse",
        severity: "critical",
        status: 403,
        err_class: "policy_blocked",
        ttft_ms: 12,
        total_ms: 18,
        bytes: 256,
        message: "Blocked write tool call on read-only profile",
      },
      {
        id: 2,
        ts: "2026-12-03T14:50:01Z",
        req_id: "req-102",
        source: "probe-edge-1",
        node_id: "edge-1",
        service: "cardo-probe",
        kind: "probe_log",
        severity: "ok",
        status: 200,
        err_class: "none",
        ttft_ms: null,
        total_ms: 4,
        bytes: 128,
        message: "Heartbeat acknowledged cleanly",
      },
    ];

    expect(
      filterLogEntriesOptimistic(sample, {
        sourceFilter: "all",
        onlyErrors: true,
        keyword: "",
      }).map((e) => e.id),
    ).toEqual([1]);

    expect(
      filterLogEntriesOptimistic(sample, {
        sourceFilter: "kind:probe_log",
        onlyErrors: false,
        keyword: "heartbeat",
      }).map((e) => e.id),
    ).toEqual([2]);

    expect(
      filterLogEntriesOptimistic(sample, {
        sourceFilter: "source:ai_pipe",
        onlyErrors: false,
        keyword: "req-101",
      }).map((e) => e.id),
    ).toEqual([1]);
  });
});

describe("CommandPalette filtering and global hotkey editability guard", () => {
  it("ranks prefix matches first and matches multi-token queries across metadata", () => {
    const noop = () => {};
    const items: PaletteItem[] = [
      { id: "1", group: "Navigate", label: "Hub", subtitle: "/", onSelect: noop },
      {
        id: "2",
        group: "Navigate",
        label: "Network",
        subtitle: "/network",
        onSelect: noop,
      },
      {
        id: "3",
        group: "Services",
        label: "Memory Gateway",
        subtitle: "http://127.0.0.1:18080",
        keywords: "tailnet network",
        onSelect: noop,
      },
      {
        id: "4",
        group: "Services",
        label: "Offline Node App",
        disabled: true,
        keywords: "network",
        onSelect: noop,
      },
    ];

    const ranked = filterPaletteCommands(items, "net");
    expect(ranked.map((i) => i.id)).toEqual(["2", "3", "4"]);

    const multi = filterPaletteCommands(items, "memory tailnet");
    expect(multi.map((i) => i.id)).toEqual(["3"]);
  });

  it("detects editable form targets so global shortcuts never hijack typing", () => {
    expect(isEditableTarget({ tagName: "INPUT" } as unknown as EventTarget)).toBe(true);
    expect(isEditableTarget({ tagName: "textarea" } as unknown as EventTarget)).toBe(true);
    expect(isEditableTarget({ tagName: "SELECT" } as unknown as EventTarget)).toBe(true);
    expect(
      isEditableTarget({ tagName: "DIV", isContentEditable: true } as unknown as EventTarget),
    ).toBe(true);
    expect(isEditableTarget({ tagName: "BUTTON" } as unknown as EventTarget)).toBe(false);
    expect(isEditableTarget(null)).toBe(false);
  });

  it("steps active palette index across disabled items with forward and reverse wraparound", () => {
    const noop = () => {};
    const mixed: PaletteItem[] = [
      { id: "a", group: "Navigate", label: "Hub", onSelect: noop },
      { id: "b", group: "Services", label: "Offline", disabled: true, onSelect: noop },
      { id: "c", group: "Navigate", label: "Logs", onSelect: noop },
      { id: "d", group: "Services", label: "Disabled End", disabled: true, onSelect: noop },
    ];

    expect(stepActivePaletteIndex(mixed, 0, 1)).toBe(2);
    expect(stepActivePaletteIndex(mixed, 2, 1)).toBe(0);
    expect(stepActivePaletteIndex(mixed, 0, -1)).toBe(2);
    expect(stepActivePaletteIndex(mixed, 2, -1)).toBe(0);
    expect(stepActivePaletteIndex(mixed, -1, 1)).toBe(0);
    expect(stepActivePaletteIndex(mixed, -1, -1)).toBe(2);
    expect(stepActivePaletteIndex(mixed, 99, 1)).toBe(0);
    expect(stepActivePaletteIndex(mixed, 99, -1)).toBe(2);

    const singleEnabled: PaletteItem[] = [
      { id: "d1", group: "Actions", label: "Disabled 1", disabled: true, onSelect: noop },
      { id: "e1", group: "Actions", label: "Enabled", onSelect: noop },
      { id: "d2", group: "Actions", label: "Disabled 2", disabled: true, onSelect: noop },
    ];
    expect(stepActivePaletteIndex(singleEnabled, 1, 1)).toBe(1);
    expect(stepActivePaletteIndex(singleEnabled, 1, -1)).toBe(1);

    const allDisabled: PaletteItem[] = [
      { id: "x", group: "Actions", label: "X", disabled: true, onSelect: noop },
      { id: "y", group: "Actions", label: "Y", disabled: true, onSelect: noop },
    ];
    expect(stepActivePaletteIndex(allDisabled, 0, 1)).toBe(-1);
    expect(stepActivePaletteIndex(allDisabled, 0, -1)).toBe(-1);
    expect(stepActivePaletteIndex([], 0, 1)).toBe(-1);
    expect(stepActivePaletteIndex([], 0, -1)).toBe(-1);
  });

  it("traps Tab and Shift+Tab focus cleanly inside modal dialog boundaries", () => {
    expect(resolveFocusTrapTarget(0, -1, false, false, false)).toBe("dialog");
    expect(resolveFocusTrapTarget(0, -1, true, true, true)).toBe("dialog");

    expect(resolveFocusTrapTarget(3, 2, true, false, false)).toBe("first");
    expect(resolveFocusTrapTarget(3, 1, true, false, false)).toBeNull();
    expect(resolveFocusTrapTarget(3, -1, false, false, false)).toBe("first");

    expect(resolveFocusTrapTarget(3, 0, true, false, true)).toBe("last");
    expect(resolveFocusTrapTarget(3, -1, true, true, true)).toBe("last");
    expect(resolveFocusTrapTarget(3, 1, true, false, true)).toBeNull();
    expect(resolveFocusTrapTarget(3, -1, false, false, true)).toBe("last");
  });

  it("wires window Escape/Tab keydown listener and combobox aria-activedescendant in CommandPalette", () => {
    const palettePath = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      "../src/components/CommandPalette.tsx",
    );
    const src = fs.readFileSync(palettePath, "utf8");
    expect(src).toContain('window.addEventListener("keydown", onWindowKeyDown)');
    expect(src).toContain('window.removeEventListener("keydown", onWindowKeyDown)');
    expect(src).toContain('role="combobox"');
    expect(src).toContain('aria-expanded="true"');
    expect(src).toContain("aria-controls={PALETTE_LISTBOX_ID}");
    expect(src).toContain("aria-activedescendant={activeDescendantId}");
    expect(src).toContain("id={`cardo-palette-opt-${idx}`}");
    expect(src).toContain("aria-disabled={item.disabled || undefined}");
    expect(src).toContain("tabIndex={-1}");
  });
});
