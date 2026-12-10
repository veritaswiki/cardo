import { describe, expect, it } from "vitest";
import {
  memUsagePct,
  nodeHealth,
  nodeRttLabel,
  nodeTileDotTone,
  nodeTone,
  nodeToneLabel,
  stealBadgeTone,
  totalCpuPct,
  unitTone,
  utilTone,
} from "../src/components/NetworkNodeDrawer.tsx";
import { formatLatencyMs } from "../src/lib/format.ts";
import type { NodeStatus, ServiceUnitStatus } from "../src/types/cardo.ts";

function makeUnit(overrides: Partial<ServiceUnitStatus> = {}): ServiceUnitStatus {
  return {
    name: "cardo-agent.service",
    scope: "system",
    active: true,
    state: "active",
    memory_mib: 42.5,
    latency_ms: 4,
    ...overrides,
  } as ServiceUnitStatus;
}

function makeNode(overrides: Partial<NodeStatus> = {}): NodeStatus {
  return {
    id: "node-1",
    display_name: "Alpha",
    role: "worker",
    source: "tailscale",
    last_seen: "2026-01-01T00:00:00Z",
    reachable: true,
    error: null,
    tailscale_ip: null,
    tailscale_relay: null,
    rtt_ms: 12.4,
    cpu_user_pct: 10,
    cpu_system_pct: 5,
    cpu_steal_pct: 1,
    load_1m: 0.5,
    cpu_cores: 4,
    mem_used_mib: 2048,
    mem_total_mib: 8192,
    rss_kib: 16384,
    uptime_secs: 3600,
    disks: [],
    services: [],
    ...overrides,
  } as NodeStatus;
}

describe("stealBadgeTone", () => {
  it("evaluates threshold boundaries accurately", () => {
    expect(stealBadgeTone(-5)).toBeNull();
    expect(stealBadgeTone(-0)).toBeNull();
    expect(stealBadgeTone(0)).toBeNull();
    expect(stealBadgeTone(19.99)).toBeNull();
    expect(stealBadgeTone(20)).toBe("warn");
    expect(stealBadgeTone(34.99)).toBe("warn");
    expect(stealBadgeTone(35)).toBe("crit");
    expect(stealBadgeTone(100)).toBe("crit");
  });

  it("returns null for null and non-finite numbers", () => {
    expect(stealBadgeTone(null)).toBeNull();
    expect(stealBadgeTone(Number.NaN)).toBeNull();
    expect(stealBadgeTone(Number.POSITIVE_INFINITY)).toBeNull();
    expect(stealBadgeTone(Number.NEGATIVE_INFINITY)).toBeNull();
  });
});

describe("utilTone", () => {
  it("evaluates threshold boundaries accurately", () => {
    expect(utilTone(-10)).toBe("ok");
    expect(utilTone(-0)).toBe("ok");
    expect(utilTone(0)).toBe("ok");
    expect(utilTone(64.99)).toBe("ok");
    expect(utilTone(65)).toBe("warn");
    expect(utilTone(84.99)).toBe("warn");
    expect(utilTone(85)).toBe("crit");
    expect(utilTone(100)).toBe("crit");
  });

  it("falls back to ok for non-finite numbers", () => {
    expect(utilTone(Number.NaN)).toBe("ok");
    expect(utilTone(Number.POSITIVE_INFINITY)).toBe("ok");
    expect(utilTone(Number.NEGATIVE_INFINITY)).toBe("ok");
  });
});

describe("nodeTone, nodeTileDotTone, nodeHealth, and nodeToneLabel", () => {
  it("maps healthy nodes across all status helpers", () => {
    const node = makeNode({
      cpu_steal_pct: 19.99,
      disks: [{ mount: "/", filesystem: "ext4", used_gib: 10, total_gib: 100, used_pct: 10, severity: "ok" } as NodeStatus["disks"][number]],
      services: [makeUnit()],
    });
    expect(nodeTone(node)).toBe("ok");
    expect(nodeTileDotTone(node)).toBe("ok");
    expect(nodeHealth(node)).toBe("healthy");
    expect(nodeToneLabel("ok")).toBe("Node healthy");
  });

  it("marks unreachable or errored nodes critical in both tone and tile dot", () => {
    for (const node of [makeNode({ reachable: false }), makeNode({ error: "timeout" })]) {
      expect(nodeTone(node)).toBe("crit");
      expect(nodeTileDotTone(node)).toBe("crit");
      expect(nodeHealth(node)).toBe("unhealthy");
    }
    expect(nodeToneLabel("crit")).toBe("Node critical");
  });

  it("downgrades reachable critical telemetry to warn in nodeTileDotTone", () => {
    const highSteal = makeNode({ cpu_steal_pct: 35 });
    const critDisk = makeNode({
      disks: [{ mount: "/var", filesystem: "ext4", used_gib: 98, total_gib: 100, used_pct: 98, severity: "critical" } as NodeStatus["disks"][number]],
    });
    for (const node of [highSteal, critDisk]) {
      expect(nodeTone(node)).toBe("crit");
      expect(nodeTileDotTone(node)).toBe("warn");
      expect(nodeHealth(node)).toBe("unhealthy");
    }
  });

  it("marks relay, warn steal, warn disk, and inactive service as warn/degraded", () => {
    const cases = [
      makeNode({ tailscale_relay: "sjc" }),
      makeNode({ cpu_steal_pct: 20 }),
      makeNode({ cpu_steal_pct: 34.99 }),
      makeNode({
        disks: [{ mount: "/", filesystem: "ext4", used_gib: 80, total_gib: 100, used_pct: 80, severity: "warn" } as NodeStatus["disks"][number]],
      }),
      makeNode({ services: [makeUnit({ active: false, state: "inactive" })] }),
    ];
    for (const node of cases) {
      expect(nodeTone(node)).toBe("warn");
      expect(nodeTileDotTone(node)).toBe("warn");
      expect(nodeHealth(node)).toBe("degraded");
    }
    expect(nodeToneLabel("warn")).toBe("Node degraded");
  });

  it("ignores non-finite cpu_steal_pct instead of triggering false alerts", () => {
    for (const steal of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const node = makeNode({ cpu_steal_pct: steal });
      expect(nodeTone(node)).toBe("ok");
      expect(nodeTileDotTone(node)).toBe("ok");
      expect(nodeHealth(node)).toBe("healthy");
    }
  });
});

describe("nodeRttLabel", () => {
  it("formats finite rtt_ms and falls back when null or non-finite", () => {
    expect(nodeRttLabel(makeNode({ rtt_ms: 14.2 }))).toBe(formatLatencyMs(14.2));
    expect(nodeRttLabel(makeNode({ rtt_ms: -0 }))).toBe(formatLatencyMs(0));
    expect(nodeRttLabel(makeNode({ rtt_ms: null, reachable: false }))).toBe("offline");
    expect(nodeRttLabel(makeNode({ rtt_ms: null, reachable: true, source: "local" }))).toBe("local");
    expect(nodeRttLabel(makeNode({ rtt_ms: null, reachable: true, source: "tailscale" }))).toBe("—");
    expect(nodeRttLabel(makeNode({ rtt_ms: Number.NaN, reachable: false }))).toBe("offline");
    expect(nodeRttLabel(makeNode({ rtt_ms: Number.POSITIVE_INFINITY, reachable: true, source: "local" }))).toBe("local");
    expect(nodeRttLabel(makeNode({ rtt_ms: Number.NEGATIVE_INFINITY, reachable: true, source: "tailscale" }))).toBe("—");
  });
});

describe("unitTone", () => {
  it("normalizes whitespace and case and prioritizes inactive flag", () => {
    expect(unitTone(makeUnit({ active: true, state: "active" }))).toBe("ok");
    expect(unitTone(makeUnit({ active: true, state: "  RUNNING \n" }))).toBe("ok");
    expect(unitTone(makeUnit({ active: false, state: "active" }))).toBe("crit");
    expect(unitTone(makeUnit({ active: true, state: "  FAILED \t" }))).toBe("crit");
    expect(unitTone(makeUnit({ active: true, state: " Inactive " }))).toBe("crit");
    expect(unitTone(makeUnit({ active: true, state: "\nDEAD" }))).toBe("crit");
    expect(unitTone(makeUnit({ active: true, state: " Degraded " }))).toBe("warn");
    expect(unitTone(makeUnit({ active: true, state: "ACTIVATING" }))).toBe("warn");
    expect(unitTone(makeUnit({ active: true, state: "\treloading " }))).toBe("warn");
  });
});

describe("totalCpuPct", () => {
  it("handles null combinations, clamping, and negative zero", () => {
    expect(totalCpuPct(makeNode({ cpu_user_pct: null, cpu_system_pct: null, cpu_steal_pct: 10 }))).toBeNull();
    expect(totalCpuPct(makeNode({ cpu_user_pct: 22.5, cpu_system_pct: null, cpu_steal_pct: null }))).toBe(22.5);
    expect(totalCpuPct(makeNode({ cpu_user_pct: null, cpu_system_pct: 12, cpu_steal_pct: 3 }))).toBe(15);
    expect(totalCpuPct(makeNode({ cpu_user_pct: 70, cpu_system_pct: 35, cpu_steal_pct: 10 }))).toBe(100);
    expect(totalCpuPct(makeNode({ cpu_user_pct: -10, cpu_system_pct: 2, cpu_steal_pct: 0 }))).toBe(0);
    expect(Object.is(totalCpuPct(makeNode({ cpu_user_pct: -0, cpu_system_pct: -0, cpu_steal_pct: null })), 0)).toBe(true);
  });

  it("returns null when any participating component is non-finite", () => {
    expect(totalCpuPct(makeNode({ cpu_user_pct: Number.NaN, cpu_system_pct: 5, cpu_steal_pct: 0 }))).toBeNull();
    expect(totalCpuPct(makeNode({ cpu_user_pct: 10, cpu_system_pct: Number.POSITIVE_INFINITY, cpu_steal_pct: 0 }))).toBeNull();
    expect(totalCpuPct(makeNode({ cpu_user_pct: 10, cpu_system_pct: 5, cpu_steal_pct: Number.NEGATIVE_INFINITY }))).toBeNull();
  });
});

describe("memUsagePct", () => {
  it("computes clamped memory percentages and rejects invalid totals or non-finite inputs", () => {
    expect(memUsagePct(makeNode({ mem_used_mib: 2048, mem_total_mib: 8192 }))).toBe(25);
    expect(memUsagePct(makeNode({ mem_used_mib: 10000, mem_total_mib: 8192 }))).toBe(100);
    expect(memUsagePct(makeNode({ mem_used_mib: -50, mem_total_mib: 8192 }))).toBe(0);
    expect(memUsagePct(makeNode({ mem_used_mib: 100, mem_total_mib: 0 }))).toBeNull();
    expect(memUsagePct(makeNode({ mem_used_mib: 100, mem_total_mib: -1024 }))).toBeNull();
    expect(memUsagePct(makeNode({ mem_used_mib: null, mem_total_mib: 8192 }))).toBeNull();
    expect(memUsagePct(makeNode({ mem_used_mib: 1024, mem_total_mib: null }))).toBeNull();
    expect(memUsagePct(makeNode({ mem_used_mib: Number.NaN, mem_total_mib: 8192 }))).toBeNull();
    expect(memUsagePct(makeNode({ mem_used_mib: 1024, mem_total_mib: Number.POSITIVE_INFINITY }))).toBeNull();
  });
});
