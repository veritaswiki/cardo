import { describe, expect, it } from "vitest";
import {
  accessBadgeTone,
  deriveHubSummary,
  isServiceOffline,
  moduleHealthTone,
  safeServiceHref,
} from "../src/lib/hubModel.ts";
import type {
  HubSnapshot,
  ModuleStatusView,
  PortalAccessBadge,
  PortalServiceView,
} from "../src/types/cardo.ts";

function makeService(
  overrides: Partial<PortalServiceView> = {},
): PortalServiceView {
  return {
    id: "svc-app",
    name: "App Portal",
    url: "https://app.cardo.example",
    access_badge: "tailnet_direct",
    health: "healthy",
    issue_badge: null,
    latency_ms: 12,
    ...overrides,
  } as PortalServiceView;
}

function makeModule(
  slot: ModuleStatusView["slot"],
  status: ModuleStatusView["health"]["status"],
): ModuleStatusView {
  return {
    slot,
    module_id: `mod-${slot}`,
    version: "0.1.0",
    state: "active",
    inflight: 0,
    health: status === "healthy" ? { status: "healthy" } : { status, reason: "check failed" },
  } as ModuleStatusView;
}

function makeSnapshot(overrides: Partial<HubSnapshot> = {}): HubSnapshot {
  return {
    overall: "info",
    active_streams: 2,
    dropped_events: 0,
    groups: [{ id: "g1", title: "Core", services: [makeService()] }],
    modules: [makeModule("portal", "healthy"), makeModule("ledger", "healthy")],
    alerts: [],
    update: {
      current_version: "0.3.0",
      latest_version: null,
      update_available: false,
      state: "idle",
      defer_reasons: [],
    },
    ...overrides,
  } as HubSnapshot;
}

describe("hubModel tone helpers", () => {
  it("maps all 4 PortalAccessBadge values to semantic tones", () => {
    const cases: Array<[PortalAccessBadge, ReturnType<typeof accessBadgeTone>]> = [
      ["local_loopback", "accent"],
      ["tailnet_direct", "ok"],
      ["cloudflare_public", "muted"],
      ["offline", "crit"],
    ];
    for (const [badge, expected] of cases) {
      expect(accessBadgeTone(badge)).toBe(expected);
    }
  });

  it("maps module health statuses to semantic tones", () => {
    expect(moduleHealthTone("healthy")).toBe("ok");
    expect(moduleHealthTone("degraded")).toBe("warn");
    expect(moduleHealthTone("unhealthy")).toBe("crit");
  });
});

describe("safeServiceHref", () => {
  it("accepts https, http, and single-slash relative paths", () => {
    expect(safeServiceHref("https://app.cardo.example")).toBe(
      "https://app.cardo.example",
    );
    expect(safeServiceHref("http://127.0.0.1:8080/status")).toBe(
      "http://127.0.0.1:8080/status",
    );
    expect(safeServiceHref("  https://cardo.example/path?a=1#top  ")).toBe(
      "https://cardo.example/path?a=1#top",
    );
    expect(safeServiceHref("/local")).toBe("/local");
  });

  it("rejects dangerous schemes, protocol-relative URLs, empty strings, and control chars", () => {
    for (const input of [
      null,
      undefined,
      "",
      "   ",
      "javascript:alert(1)",
      "JAVASCRIPT:void(0)",
      "data:text/html,<script>alert(1)</script>",
      "vbscript:msgbox(1)",
      "//evil.example",
      "/\\evil.example",
      "https://cardo.example/\nheader",
      "/local\u0000null",
      "file:///etc/passwd",
      "relative/path",
    ]) {
      expect(safeServiceHref(input)).toBeNull();
    }
  });
});

describe("isServiceOffline", () => {
  it("marks service offline when badge is offline or url is empty/unsafe", () => {
    expect(
      isServiceOffline(
        makeService({ access_badge: "offline", url: "https://app.cardo.example" }),
      ),
    ).toBe(true);
    expect(isServiceOffline(makeService({ url: "" }))).toBe(true);
    expect(
      isServiceOffline(makeService({ url: "javascript:alert(1)" })),
    ).toBe(true);
    expect(isServiceOffline(makeService())).toBe(false);
  });
});

describe("deriveHubSummary", () => {
  it("toggles slot visibility based on module health and slotsOverride", () => {
    const healthy = deriveHubSummary(makeSnapshot(), null);
    expect(healthy.healthyModules).toBe(2);
    expect(healthy.totalModules).toBe(2);
    expect(healthy.showSlots).toBe(false);
    expect(deriveHubSummary(makeSnapshot(), true).showSlots).toBe(true);

    const degradedSnap = makeSnapshot({
      modules: [makeModule("portal", "healthy"), makeModule("ledger", "degraded")],
    });
    expect(deriveHubSummary(degradedSnap, null).showSlots).toBe(true);
    expect(deriveHubSummary(degradedSnap, false).showSlots).toBe(false);

    const empty = deriveHubSummary(makeSnapshot({ modules: [] }), null);
    expect(empty.totalModules).toBe(0);
    expect(empty.showSlots).toBe(false);
  });

  it("computes alert flags, updateSummary, and updateTitle", () => {
    const snap = makeSnapshot({
      alerts: [
        {
          id: "a1",
          source: "mesh",
          title: "Node down",
          detail: "timeout",
          severity: "critical",
          ts: "2026-12-10T00:00:00Z",
        },
      ] as HubSnapshot["alerts"],
      update: {
        current_version: "0.3.0",
        latest_version: "0.4.0",
        update_available: true,
        state: "deferred",
        defer_reasons: ["active streams", "outside window"],
      },
    });
    const summary = deriveHubSummary(snap, null);
    expect(summary.hasAlerts).toBe(true);
    expect(summary.hasCritical).toBe(true);
    expect(summary.updateSummary).toBe("v0.4.0 ready (deferred)");
    expect(summary.updateTitle).toBe("active streams; outside window");

    const idle = deriveHubSummary(makeSnapshot(), null);
    expect(idle.updateSummary).toBe("v0.3.0 · idle");
    expect(idle.updateTitle).toBeUndefined();
  });
});
