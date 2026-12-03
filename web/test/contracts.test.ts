import { describe, expect, it } from "vitest";
import {
  CardoApiError,
  buildLogQueryParams,
  diagnosticSnapshotFilename,
  fetchAiConnect,
  fetchDiagnostics,
  fetchHealthz,
  fetchHub,
  fetchLogs,
  fetchModules,
  fetchNetwork,
  fetchUpdateStatus,
  formatDiagnosticSnapshot,
  postControlApply,
  postControlPlan,
  postControlRollback,
  unwrapEnvelope,
  type FetchLike,
} from "../src/api/client.ts";
import { pageToPath, resolvePageRoute } from "../src/App.tsx";
import {
  accessBadgeLabel,
  errorClassTone,
  formatBytes,
  formatContextWindow,
  formatLatencyMs,
  formatUptime,
} from "../src/lib/format.ts";
import type {
  AiConnectSnapshot,
  ApiEnvelope,
  ApplyReceipt,
  DiagnosticBundle,
  HealthzResponse,
  HubSnapshot,
  LogsResponse,
  ModuleStatusView,
  NetworkSnapshot,
  PlanReceipt,
  RollbackReceipt,
  UpdateStatusView,
} from "../src/types/cardo.ts";

function makeMockFetch(
  status: number,
  body: unknown,
  onCall?: (url: string, init?: RequestInit) => void,
): FetchLike {
  return async (input, init) => {
    onCall?.(input, init);
    return new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  };
}

const SAMPLE_TS = "2026-12-03T14:50:00Z";

const SAMPLE_MODULES: ModuleStatusView[] = [
  {
    slot: "identity",
    module_id: "cardo-builtin-identity",
    version: "0.1.0",
    builtin: true,
    state: "active",
    health: { status: "healthy" },
    inflight: 0,
    capabilities: ["read_config", "read_secrets_ref"],
    last_switched_at: null,
  },
  {
    slot: "ai_pipe",
    module_id: "cardo-builtin-ai-pipe",
    version: "0.1.0",
    builtin: true,
    state: "active",
    health: { status: "degraded", reason: "upstream latency elevated" },
    inflight: 2,
    capabilities: ["inspect_traffic", "modify_headers", "enforce_tool_policy"],
    last_switched_at: SAMPLE_TS,
  },
];

const SAMPLE_UPDATE: UpdateStatusView = {
  current_version: "0.1.0",
  latest_version: null,
  update_available: false,
  state: "idle",
  idle_gate_allowed: false,
  defer_reasons: ["outside_idle_window"],
  last_checked_at: SAMPLE_TS,
  backup_available: true,
};

const SAMPLE_HUB: HubSnapshot = {
  version: "0.1.0",
  generated_at: SAMPLE_TS,
  overall: "ok",
  active_streams: 3,
  dropped_events: 0,
  alerts: [],
  groups: [
    {
      id: "ai-infra",
      title: "AI Infrastructure",
      services: [
        {
          id: "nmem-ui",
          name: "Memory Store",
          group: "ai-infra",
          url: "http://127.0.0.1:14242",
          fallback_url: "https://mem.cardo.example",
          access_badge: "local_loopback",
          health: "healthy",
          latency_ms: 8,
          issue_badge: null,
          endpoint_id: "nmem-local",
        },
      ],
    },
  ],
  modules: SAMPLE_MODULES,
  update: SAMPLE_UPDATE,
};

const SAMPLE_NETWORK: NetworkSnapshot = {
  generated_at: SAMPLE_TS,
  tailscale_online: true,
  tailscale_self_ip: "100.64.0.10",
  nodes: [
    {
      id: "hub-main",
      display_name: "Hub Main",
      role: "hub",
      source: "local",
      reachable: true,
      tailscale_ip: "100.64.0.10",
      tailscale_relay: null,
      rtt_ms: 0.4,
      cpu_cores: 4,
      cpu_user_pct: 6.2,
      cpu_system_pct: 1.8,
      cpu_steal_pct: 0.3,
      load_1m: 0.42,
      mem_used_mib: 1420,
      mem_total_mib: 8192,
      uptime_secs: 93600,
      disks: [
        {
          mount: "/",
          filesystem: "/dev/vda1",
          total_gib: 80.0,
          used_gib: 24.5,
          avail_gib: 55.5,
          used_pct: 31,
          severity: "ok",
        },
      ],
      services: [
        {
          name: "cardo",
          scope: "user",
          active: true,
          state: "active",
          memory_mib: 22.4,
          latency_ms: 2,
        },
      ],
      rss_kib: 22938,
      last_seen: SAMPLE_TS,
      error: null,
    },
  ],
  ingress_routes: [
    {
      id: "mem-primary",
      public_host: "mem.cardo.example",
      path_prefix: "/mcp",
      exposure: "cloudflare_public",
      auth_mode: "amp_jwt",
      target: "http://127.0.0.1:18080",
      health: "healthy",
      latency_ms: 14,
      track: "primary",
    },
  ],
  tailscale_exposures: [
    {
      port: 18080,
      exposure: "tailnet_only",
      protocol: "https",
      target: "http://127.0.0.1:18080",
      dns_name: "hub-main.cardo.example",
      note: "Cardo private hub",
    },
  ],
};

const SAMPLE_AI_CONNECT: AiConnectSnapshot = {
  generated_at: SAMPLE_TS,
  mcp_profiles: [
    {
      id: "nmem-ro",
      path: "/mcp/nmem/ro",
      upstream_id: "nmem-local",
      auth_scheme: "amp_jwt",
      read_only: true,
      upstream_tool_count: 101,
      exposed_tool_count: 12,
      allow_tools: ["memory_search", "memory_get"],
      deny_tools: ["memory_delete"],
      strip_headers: ["x-nmem-space-protocol"],
      inject_headers: { "x-nowledge-tool-schema-profile": "google_genai" },
      max_response_bytes: 262144,
      health: "healthy",
    },
  ],
  model_contracts: [
    {
      alias: "cardo/reasoner-high",
      upstream_id: "model-gateway-local",
      upstream_model: "example-reasoner-v4",
      context_window: 200000,
      max_output_tokens: 16384,
      allowed_efforts: ["low", "medium", "high"],
      denied_efforts: ["xhigh"],
      rpm_limit: 30,
      daily_budget_usd: 15.0,
      enabled: true,
      phase_note: "Phase 2 north-bound logical model contract",
    },
  ],
  client_snippets: [
    {
      client: "generic-mcp",
      label: "Generic MCP",
      transport: "streamable_http",
      endpoint_url: "https://mem.cardo.example/mcp/nmem/ro",
      snippet: '{"url":"https://mem.cardo.example/mcp/nmem/ro"}',
      notes: ["Injects safe schema profile header automatically."],
    },
  ],
  recent_plans: [
    {
      plan_id: "plan-20261203-01",
      created_at: SAMPLE_TS,
      status: "applied",
      summary: "Added nmem-ro profile",
      added_count: 1,
      removed_count: 0,
      changed_count: 2,
      config_sha256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    },
  ],
  control_mcp_path: "/cardo/mcp",
  can_rollback: true,
};

const SAMPLE_LOGS: LogsResponse = {
  generated_at: SAMPLE_TS,
  total_matched: 2,
  truncated: false,
  available_sources: ["ai_pipe", "cardo", "edge-relay-1"],
  entries: [
    {
      id: 101,
      ts: SAMPLE_TS,
      req_id: "req-abc123",
      source: "ai_pipe",
      node_id: "hub-main",
      service: "cardo",
      kind: "gateway_pulse",
      severity: "warn",
      status: 403,
      err_class: "policy_blocked",
      ttft_ms: 4,
      total_ms: 5,
      bytes: 192,
      message: "POST /mcp/nmem/ro blocked write tool memory_delete",
    },
  ],
};

const SAMPLE_DIAGNOSTICS: DiagnosticBundle = {
  generated_at: SAMPLE_TS,
  cardo_version: "0.1.0",
  overall: "ok",
  active_streams: 1,
  dropped_events: 0,
  config_sha256: "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
  alerts: [],
  nodes: SAMPLE_NETWORK.nodes,
  modules: SAMPLE_MODULES,
  recent_errors: SAMPLE_LOGS.entries,
  recent_pulses: [
    {
      ts: SAMPLE_TS,
      req_id: "req-abc123",
      source: "ai_pipe",
      endpoint_id: "nmem-local",
      kind: "gateway_pulse",
      severity: "ok",
      status: 200,
      err_class: "none",
      ttft_ms: 12,
      total_ms: 34,
      bytes: 512,
      redacted_summary: "POST /mcp/nmem/ro -> 200 (stripped x-nmem-space-protocol)",
    },
  ],
};

describe("ApiEnvelope & wire contract parsing", () => {
  it("unwraps valid ApiEnvelope with warnings", () => {
    const env: ApiEnvelope<HubSnapshot> = {
      ok: true,
      ts: SAMPLE_TS,
      data: SAMPLE_HUB,
      error: null,
      warnings: ["update publisher pubkey not configured"],
    };

    const unwrapped = unwrapEnvelope<HubSnapshot>(env, 200);
    expect(unwrapped.data.version).toBe("0.1.0");
    expect(unwrapped.data.modules[1]?.health).toEqual({
      status: "degraded",
      reason: "upstream latency elevated",
    });
    expect(unwrapped.warnings).toEqual(["update publisher pubkey not configured"]);
  });

  it("throws structured CardoApiError on error envelope", () => {
    const env: ApiEnvelope<null> = {
      ok: false,
      ts: SAMPLE_TS,
      data: null,
      error: {
        code: "policy_blocked",
        err_class: "policy_blocked",
        message: "write tool blocked on read-only profile",
      },
      warnings: [],
    };

    expect(() => unwrapEnvelope(env, 403)).toThrowError(CardoApiError);
    try {
      unwrapEnvelope(env, 403);
    } catch (err) {
      const apiErr = err as CardoApiError;
      expect(apiErr.code).toBe("policy_blocked");
      expect(apiErr.errClass).toBe("policy_blocked");
      expect(apiErr.httpStatus).toBe(403);
      expect(apiErr.data).toBeNull();
    }
  });

  it("preserves ApplyReceipt data on HTTP 422 auto-rollback error envelopes", async () => {
    const rolledBackReceipt: ApplyReceipt = {
      plan_id: "plan_0123456789ab",
      applied_at: SAMPLE_TS,
      backup_path: "./data/backups/cardo-20261203.yaml",
      old_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      new_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      rolled_back_on_error: true,
    };
    const env: ApiEnvelope<ApplyReceipt> = {
      ok: false,
      ts: SAMPLE_TS,
      data: rolledBackReceipt,
      error: {
        code: "apply_self_check_failed_rolled_back",
        err_class: "config_invalid",
        message: "upstream listener self-check failed",
      },
      warnings: ["previous RuntimeState preserved (auto-rollback)"],
    };

    let caught: unknown = null;
    try {
      await postControlApply(
        rolledBackReceipt.plan_id,
        undefined,
        makeMockFetch(422, env),
      );
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(CardoApiError);
    const apiErr = caught as CardoApiError<ApplyReceipt>;
    expect(apiErr.httpStatus).toBe(422);
    expect(apiErr.code).toBe("apply_self_check_failed_rolled_back");
    expect(apiErr.errClass).toBe("config_invalid");
    expect(apiErr.warnings).toEqual([
      "previous RuntimeState preserved (auto-rollback)",
    ]);
    expect(apiErr.data).toEqual(rolledBackReceipt);
    expect(apiErr.data?.rolled_back_on_error).toBe(true);
  });

  it("parses GET /healthz envelope into locked HealthzResponse contract", async () => {
    const sampleHealthz: HealthzResponse = {
      status: "ok",
      version: "0.1.0",
      active_streams: 2,
      dropped_events: 0,
      rss_kib: 14200,
      modules_healthy: true,
      idle_gate_ready: false,
    };
    const seen: string[] = [];
    const res = await fetchHealthz(
      undefined,
      makeMockFetch(
        200,
        { ok: true, ts: SAMPLE_TS, data: sampleHealthz, error: null, warnings: [] },
        (url) => seen.push(url),
      ),
    );
    expect(seen).toEqual(["/healthz"]);
    expect(res.data).toEqual(sampleHealthz);
  });

  it("rejects malformed or empty-data envelopes", () => {
    expect(() => unwrapEnvelope("not-an-object", 500)).toThrow(CardoApiError);
    expect(() =>
      unwrapEnvelope({ ok: true, ts: SAMPLE_TS, data: null, error: null, warnings: [] }, 200),
    ).toThrow(CardoApiError);
  });

  it("consumes all GET endpoints against locked snake_case wire shapes", async () => {
    const seen: string[] = [];

    const hub = await fetchHub(
      undefined,
      makeMockFetch(200, { ok: true, ts: SAMPLE_TS, data: SAMPLE_HUB, error: null, warnings: [] }, (u) => seen.push(u)),
    );
    expect(hub.data.groups[0]?.services[0]?.access_badge).toBe("local_loopback");

    const net = await fetchNetwork(
      undefined,
      makeMockFetch(200, { ok: true, ts: SAMPLE_TS, data: SAMPLE_NETWORK, error: null, warnings: [] }, (u) => seen.push(u)),
    );
    expect(net.data.ingress_routes[0]?.public_host).toBe("mem.cardo.example");
    expect(net.data.tailscale_exposures[0]?.exposure).toBe("tailnet_only");

    const ai = await fetchAiConnect(
      undefined,
      makeMockFetch(200, { ok: true, ts: SAMPLE_TS, data: SAMPLE_AI_CONNECT, error: null, warnings: [] }, (u) => seen.push(u)),
    );
    expect(ai.data.mcp_profiles[0]?.upstream_tool_count).toBe(101);
    expect(ai.data.mcp_profiles[0]?.exposed_tool_count).toBe(12);
    expect(ai.data.mcp_profiles[0]?.strip_headers).toContain("x-nmem-space-protocol");

    const logs = await fetchLogs(
      { kind: "gateway_pulse", only_errors: true, keyword: "policy", limit: 50 },
      undefined,
      makeMockFetch(200, { ok: true, ts: SAMPLE_TS, data: SAMPLE_LOGS, error: null, warnings: [] }, (u) => seen.push(u)),
    );
    expect(logs.data.entries[0]?.err_class).toBe("policy_blocked");

    const diag = await fetchDiagnostics(
      undefined,
      makeMockFetch(200, { ok: true, ts: SAMPLE_TS, data: SAMPLE_DIAGNOSTICS, error: null, warnings: [] }, (u) => seen.push(u)),
    );
    expect(diag.data.recent_pulses).toHaveLength(1);

    const mods = await fetchModules(
      undefined,
      makeMockFetch(200, { ok: true, ts: SAMPLE_TS, data: SAMPLE_MODULES, error: null, warnings: [] }, (u) => seen.push(u)),
    );
    expect(mods.data).toHaveLength(2);

    const upd = await fetchUpdateStatus(
      undefined,
      makeMockFetch(200, { ok: true, ts: SAMPLE_TS, data: SAMPLE_UPDATE, error: null, warnings: [] }, (u) => seen.push(u)),
    );
    expect(upd.data.backup_available).toBe(true);

    expect(seen).toEqual([
      "/api/hub",
      "/api/network",
      "/api/ai-connect",
      "/api/logs?kind=gateway_pulse&only_errors=true&keyword=policy&limit=50",
      "/api/diagnostics",
      "/api/modules",
      "/api/update/status",
    ]);
  });

  it("sends exact JSON request bodies for POST control plan/apply/rollback", async () => {
    const calls: Array<{ url: string; method?: string; body?: string }> = [];

    const planReceipt: PlanReceipt = {
      plan_id: "plan-001",
      created_at: SAMPLE_TS,
      expires_at: "2026-12-03T15:00:00Z",
      proposed_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      diff: {
        added: [{ path: "portal.groups[id=extra]", value: { id: "extra" } }],
        removed: [],
        changed: [{ path: "server.port", before: 18080, after: 18081 }],
        valid: true,
        errors: [],
        warnings: [],
        old_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        new_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      },
    };

    const planRes = await postControlPlan(
      "version: 1\n",
      undefined,
      makeMockFetch(200, { ok: true, ts: SAMPLE_TS, data: planReceipt, error: null, warnings: [] }, (url, init) => {
        calls.push({ url, method: init?.method, body: String(init?.body ?? "") });
      }),
    );
    expect(planRes.data.diff.valid).toBe(true);

    const applyReceipt: ApplyReceipt = {
      plan_id: "plan-001",
      applied_at: SAMPLE_TS,
      backup_path: "./data/backups/cardo-20261203.yaml",
      old_sha256: planReceipt.diff.old_sha256,
      new_sha256: planReceipt.proposed_sha256,
      rolled_back_on_error: false,
    };

    const applyRes = await postControlApply(
      "plan-001",
      undefined,
      makeMockFetch(200, { ok: true, ts: SAMPLE_TS, data: applyReceipt, error: null, warnings: [] }, (url, init) => {
        calls.push({ url, method: init?.method, body: String(init?.body ?? "") });
      }),
    );
    expect(applyRes.data.rolled_back_on_error).toBe(false);

    const rbReceipt: RollbackReceipt = {
      rolled_back_at: SAMPLE_TS,
      restored_from: "./data/backups/cardo-20261203.yaml",
      restored_sha256: planReceipt.diff.old_sha256,
    };

    const rbRes = await postControlRollback(
      undefined,
      makeMockFetch(200, { ok: true, ts: SAMPLE_TS, data: rbReceipt, error: null, warnings: [] }, (url, init) => {
        calls.push({ url, method: init?.method, body: String(init?.body ?? "") });
      }),
    );
    expect(rbRes.data.restored_sha256).toBe(planReceipt.diff.old_sha256);

    expect(calls).toEqual([
      { url: "/api/control/plan", method: "POST", body: '{"yaml":"version: 1\\n"}' },
      { url: "/api/control/apply", method: "POST", body: '{"plan_id":"plan-001"}' },
      { url: "/api/control/rollback", method: "POST", body: "{}" },
    ]);
  });
});

describe("buildLogQueryParams & formatDiagnosticSnapshot", () => {
  it("omits empty/false filters and cleanly encodes non-empty query params", () => {
    expect(buildLogQueryParams({})).toBe("");
    expect(
      buildLogQueryParams({
        source: "  ",
        keyword: "",
        only_errors: false,
        limit: 0,
      }),
    ).toBe("");

    expect(
      buildLogQueryParams({
        source: "ai_pipe",
        node_id: "hub-main",
        service: "cardo",
        kind: "gateway_pulse",
        only_errors: true,
        keyword: "x-nmem-space-protocol 403",
        limit: 125.9,
      }),
    ).toBe(
      "?source=ai_pipe&node_id=hub-main&service=cardo&kind=gateway_pulse&only_errors=true&keyword=x-nmem-space-protocol+403&limit=125",
    );
  });

  it("formats diagnostic snapshot JSON and deterministic filename", () => {
    const formatted = formatDiagnosticSnapshot(SAMPLE_DIAGNOSTICS);
    expect(formatted.endsWith("\n")).toBe(true);
    const roundTrip = JSON.parse(formatted) as DiagnosticBundle;
    expect(roundTrip.cardo_version).toBe("0.1.0");
    expect(roundTrip.recent_errors[0]?.err_class).toBe("policy_blocked");

    expect(diagnosticSnapshotFilename(SAMPLE_DIAGNOSTICS)).toBe(
      "cardo-diagnostics-20261203T145000Z.json",
    );
  });

  it("formats human-readable instrumentation metrics deterministically", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(262144)).toBe("256 KiB");
    expect(formatLatencyMs(4.2)).toBe("4.2 ms");
    expect(formatLatencyMs(1250)).toBe("1.25 s");
    expect(formatContextWindow(200000)).toBe("200k");
    expect(formatContextWindow(1000000)).toBe("1M");
    expect(formatUptime(93600)).toBe("1d 2h");
    expect(accessBadgeLabel("local_loopback")).toBe("Local");
    expect(accessBadgeLabel("tailnet_direct")).toBe("Tailnet");
    expect(accessBadgeLabel("cloudflare_public")).toBe("Cloudflare");
    expect(errorClassTone("policy_blocked")).toBe("crit");
    expect(errorClassTone("bad_header")).toBe("warn");
    expect(errorClassTone("truncated")).toBe("accent");
  });
});

describe("SPA pathname and legacy hash route resolution", () => {
  it("resolves canonical pathname routes without extra normalization", () => {
    expect(resolvePageRoute("/", "")).toEqual({
      page: "hub",
      canonicalPath: "/",
      needsNormalization: false,
    });
    expect(resolvePageRoute("/network", "")).toEqual({
      page: "network",
      canonicalPath: "/network",
      needsNormalization: false,
    });
    expect(resolvePageRoute("/ai-connect", "")).toEqual({
      page: "ai-connect",
      canonicalPath: "/ai-connect",
      needsNormalization: false,
    });
    expect(resolvePageRoute("/logs", "")).toEqual({
      page: "logs",
      canonicalPath: "/logs",
      needsNormalization: false,
    });
  });

  it("normalizes trailing slashes, /hub alias, and legacy hash routes to canonical pathnames", () => {
    expect(resolvePageRoute("/hub", "")).toEqual({
      page: "hub",
      canonicalPath: "/",
      needsNormalization: true,
    });
    expect(resolvePageRoute("/network/", "")).toEqual({
      page: "network",
      canonicalPath: "/network",
      needsNormalization: true,
    });
    expect(resolvePageRoute("/", "#network")).toEqual({
      page: "network",
      canonicalPath: "/network",
      needsNormalization: true,
    });
    expect(resolvePageRoute("/", "#/ai-connect")).toEqual({
      page: "ai-connect",
      canonicalPath: "/ai-connect",
      needsNormalization: true,
    });
    expect(resolvePageRoute("/network", "#logs")).toEqual({
      page: "logs",
      canonicalPath: "/logs",
      needsNormalization: true,
    });
    expect(resolvePageRoute("/", "#hub")).toEqual({
      page: "hub",
      canonicalPath: "/",
      needsNormalization: true,
    });
  });

  it("falls back unknown paths to hub and maps PageId to canonical paths", () => {
    expect(resolvePageRoute("/unknown-route", "")).toEqual({
      page: "hub",
      canonicalPath: "/",
      needsNormalization: false,
    });
    expect(pageToPath("hub")).toBe("/");
    expect(pageToPath("network")).toBe("/network");
    expect(pageToPath("ai-connect")).toBe("/ai-connect");
    expect(pageToPath("logs")).toBe("/logs");
  });
});
