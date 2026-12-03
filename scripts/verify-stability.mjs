#!/usr/bin/env node
/**
 * Cardo — Multi-Vector Concurrent Chaos & Soak Stability Harness (`scripts/verify-stability.mjs`).
 *
 * Zero external dependencies (Node.js >= 22 ESM built-ins only).
 * Hammers a real isolated `target/release/cardo` daemon on ephemeral `127.0.0.1` ports
 * for ~10 seconds simultaneously across 5 orthogonal chaos vectors:
 *   - Vector A: 24 concurrent MCP proxy workers (`tools/list`, allowed/blocked `tools/call`, bad headers)
 *   - Vector B:  8 concurrent `/v1/chat/completions` workers (200 ok, 403 denied effort, 502 mid-body reset)
 *   - Vector C:  8 concurrent SSE stream clients randomly aborting mid-stream (`active_streams` leak test)
 *   - Vector D:  8 concurrent `/api/*` readers + HMAC-SHA256 signed `/api/probe/{heartbeat,logs}` writers
 *   - Vector E: Live `POST /api/control/{plan,apply,rollback}` config hot-swaps firing during active load
 *
 * Strictly isolated to ephemeral `127.0.0.1` ports and a temp directory; never touches host services.
 *
 * Usage:
 *   node scripts/verify-stability.mjs
 *   node scripts/verify-stability.mjs --duration 10000
 *   node scripts/verify-stability.mjs --json
 */

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import {
  CARDO_BIN,
  CARDO_RSS_BUDGET_KIB,
  FAKE_OPENAI_PREFIX,
  REPO_ROOT,
  cleanEnv,
  closeServer,
  fmtKiB,
  listenServer,
  readProcMemoryKiB,
  reserveLoopbackPort,
  signProbeHmac,
  sleep,
  terminateProcess,
  waitForHealthz,
} from "./e2e/helpers.mjs";

function parseArgs(argv) {
  let jsonOutput = false;
  let durationMs = 10_000;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json") {
      jsonOutput = true;
    } else if (arg === "--duration") {
      durationMs = Number.parseInt(argv[++i] ?? "", 10);
    } else if (arg.startsWith("--duration=")) {
      durationMs = Number.parseInt(arg.slice("--duration=".length), 10);
    } else if (arg === "-h" || arg === "--help") {
      console.log(
        "Usage: node scripts/verify-stability.mjs [--duration 10000] [--json]",
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }

  assert(
    Number.isInteger(durationMs) && durationMs >= 3_000 && durationMs <= 120_000,
    `Invalid --duration: ${durationMs} (must be 3000..120000 ms)`,
  );

  return { jsonOutput, durationMs };
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

function getGitSha() {
  try {
    return execFileSync("git", ["rev-parse", "--short", "HEAD"], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    }).trim();
  } catch {
    return "unknown";
  }
}

function buildChaosConfigYaml({
  cardoPort,
  dataDir,
  adminTokenFile,
  probeHmacFile,
  mockMcpPort,
  mockModelsPort,
  extraServiceId = null,
}) {
  const extraSvc = extraServiceId
    ? `        - id: "${extraServiceId}"
          name: "Chaos Hot-Swap Service (${extraServiceId})"
          local_url: "http://127.0.0.1:${mockMcpPort}"
`
    : "";

  return `version: 1

server:
  bind_host: "127.0.0.1"
  port: ${cardoPort}
  data_dir: "${dataDir}"
  max_request_body_bytes: 4194304
  drain_timeout_secs: 5
  pulse_channel_capacity: 512

identity:
  admin_bearer_token: "file:${adminTokenFile}"
  probe_hmac_secret: "file:${probeHmacFile}"
  probe_replay_window_secs: 300
  static_bearers:
    - id: "chaos-desktop-cli"
      token_ref: "env:CARDO_DESKTOP_BEARER"
      scopes:
        - "mcp:tools"
        - "mcp:nmem"
      allowed_routes:
        - "/mcp/nmem-readonly"

vault:
  enforce_mode_0600: true
  extra_redact_patterns: []
  named_secrets: {}

ingress:
  primary_domain: "cardo.example"
  dual_track_domains: []
  routes:
    - id: "hub-chaos"
      host: "hub.cardo.example"
      path_prefix: "/"
      exposure: "tailnet_only"
      auth_mode: "admin_session"
      target_url: "http://127.0.0.1:${cardoPort}"
      track: "primary"

mesh:
  node_id: "hub-chaos"
  sample_interval_secs: 60
  probe_stale_after_secs: 120
  tailscale_enabled: false
  system_units: []
  user_units: []
  mounts:
    - "/"
  disk_warn_pct: 85
  disk_critical_pct: 95
  steal_warn_pct: 35.0
  nodes:
    - id: "edge-chaos-01"
      display_name: "Edge Chaos Relay 01"
      role: "relay"
      tailscale_ip: "100.64.0.88"
      expected_services: []

ai_pipe:
  upstreams:
    - id: "mock-nmem"
      kind: "mcp_upstream"
      url: "http://127.0.0.1:${mockMcpPort}/mcp"
      auth_mode: "strip"
      disable_keepalive: true
      timeout_secs: 15
    - id: "mock-models"
      kind: "model_upstream"
      url: "http://127.0.0.1:${mockModelsPort}/v1"
      auth_mode: "strip"
      disable_keepalive: true
      timeout_secs: 15
  mcp_profiles:
    - id: "nmem-readonly"
      path: "/mcp/nmem-readonly"
      upstream_id: "mock-nmem"
      auth_scheme: "static_bearer"
      read_only: true
      allow_tools:
        - "memory_search"
        - "memory_get"
        - "memory_list_spaces"
        - "working_memory_read"
        - "memory_stats"
      deny_tools:
        - "memory_delete"
        - "memory_purge"
      strip_headers:
        - "x-nmem-space-protocol"
      inject_headers:
        x-nowledge-tool-schema-profile: "google_genai"
      max_response_bytes: 262144
      rate_limit_rpm: 100000
      resource_name: "Chaos MCP Read-Only"
      scopes:
        - "mcp:tools"
        - "mcp:nmem"
  model_aliases:
    - alias: "cardo/chaos-fast"
      upstream_id: "mock-models"
      upstream_model: "upstream-fast-v1"
      context_window: 128000
      max_output_tokens: 8192
      allowed_efforts:
        - "low"
        - "medium"
      denied_efforts:
        - "high"
      rpm_limit: 50000
      daily_budget_usd: 10000.0
      enabled: true
      phase_note: "Chaos fast model alias"
    - alias: "cardo/chaos-broken"
      upstream_id: "mock-models"
      upstream_model: "upstream-broken-body"
      context_window: 128000
      max_output_tokens: 4096
      allowed_efforts:
        - "low"
      denied_efforts: []
      rpm_limit: 50000
      daily_budget_usd: 10000.0
      enabled: true
      phase_note: "Chaos truncated upstream body alias"

portal:
  title: "Cardo Chaos Hub"
  groups:
    - id: "core"
      title: "Core Services"
      services:
        - id: "svc-initial"
          name: "Initial Service"
          local_url: "http://127.0.0.1:${mockMcpPort}"
${extraSvc}
ledger:
  retention_days: 7
  max_query_limit: 500
  allowed_systemd_units: []
  tail_files: []
  accept_probe_logs: true

control_mcp:
  enabled: true
  path: "/cardo/mcp"
  auth_scheme: "admin_bearer"
  plan_ttl_secs: 600
  allow_apply: true
  max_backups: 20

update:
  enabled: true
  repo: "example-org/cardo"
  api_base: "https://api.github.com"
  idle_window_start: "03:00"
  idle_window_end: "05:00"
  min_idle_secs: 120
`;
}

function createChaosMockMcpServer() {
  const advertisedTools = [
    { name: "memory_search", description: "Search memories" },
    { name: "memory_get", description: "Get a memory" },
    { name: "memory_list_spaces", description: "List spaces" },
    { name: "working_memory_read", description: "Read working memory" },
    { name: "memory_stats", description: "Read memory stats" },
    { name: "memory_add", description: "Add memory" },
    { name: "memory_update", description: "Update memory" },
    { name: "memory_delete", description: "Delete memory" },
    { name: "memory_purge", description: "Purge memory" },
    { name: "memory_create_space", description: "Create space" },
    { name: "memory_edit", description: "Edit memory" },
    { name: "memory_remove", description: "Remove memory" },
    { name: "memory_write", description: "Write memory" },
    { name: "memory_reset", description: "Reset memory" },
    { name: "memory_sync", description: "Sync memory" },
    { name: "admin_debug_dump", description: "Internal debug dump" },
  ];
  const blockedTools = new Set(["memory_delete", "memory_add", "admin_debug_dump", "memory_purge"]);

  const toolsListBuf = Buffer.from(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      result: { tools: advertisedTools },
    }),
    "utf8",
  );
  const sseRewriteToolsFrame = `event: message\ndata: ${JSON.stringify({
    jsonrpc: "2.0",
    id: 2,
    result: { tools: advertisedTools },
  })}\n\n`;

  const activeTimers = new Set();
  const stats = {
    totalCalls: 0,
    sseStreamsStarted: 0,
    badHeaderLeaks: 0,
    injectMissing: 0,
    authLeaks: 0,
    blockedToolLeaks: 0,
  };

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      stats.totalCalls += 1;
      if (req.headers["x-nmem-space-protocol"] !== undefined) {
        stats.badHeaderLeaks += 1;
      }
      if (req.headers["x-nowledge-tool-schema-profile"] !== "google_genai") {
        stats.injectMissing += 1;
      }
      if (req.headers["authorization"] !== undefined) {
        stats.authLeaks += 1;
      }

      let body = {};
      try {
        body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        body = {};
      }
      const id = body?.id ?? 1;
      const toolName = body?.params?.name ?? null;
      if (toolName && blockedTools.has(toolName)) {
        stats.blockedToolLeaks += 1;
      }

      const accept = String(req.headers["accept"] ?? "");
      if (body?.method === "tools/list") {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Length": String(toolsListBuf.length),
          "Mcp-Session-Id": "chaos-session-01",
        });
        res.end(toolsListBuf);
        return;
      }

      if (body?.method === "tools/call" && accept.includes("text/event-stream")) {
        stats.sseStreamsStarted += 1;
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
          "Mcp-Session-Id": "chaos-sse-session",
        });
        const firstChunk = JSON.stringify({
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: "sse-chunk-0" }] },
        });
        res.write(`event: message\ndata: ${firstChunk}\n\n`);

        let seq = 1;
        const maxChunks = 10;
        const timer = setInterval(() => {
          if (res.destroyed || res.writableEnded) {
            clearInterval(timer);
            activeTimers.delete(timer);
            return;
          }
          if (seq === 2) {
            res.write(sseRewriteToolsFrame);
          } else {
            const payload = JSON.stringify({
              jsonrpc: "2.0",
              id,
              result: { content: [{ type: "text", text: `sse-chunk-${seq}` }] },
            });
            res.write(`event: message\ndata: ${payload}\n\n`);
          }
          seq += 1;
          if (seq >= maxChunks) {
            clearInterval(timer);
            activeTimers.delete(timer);
            res.end();
          }
        }, 25);
        activeTimers.add(timer);

        const stop = () => {
          clearInterval(timer);
          activeTimers.delete(timer);
        };
        res.on("close", stop);
        res.on("error", stop);
        return;
      }

      const okBuf = Buffer.from(
        JSON.stringify({
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify({ ok: true, tool: toolName }) }],
          },
        }),
        "utf8",
      );
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": String(okBuf.length),
      });
      res.end(okBuf);
    });
  });

  const destroyTimers = () => {
    for (const t of activeTimers) {
      clearInterval(t);
    }
    activeTimers.clear();
  };

  return { server, stats, destroyTimers };
}

function createChaosMockModelServer() {
  const stats = {
    totalCalls: 0,
    okCalls: 0,
    brokenBodyCalls: 0,
  };

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      stats.totalCalls += 1;
      let body = {};
      try {
        body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        body = {};
      }

      if (body?.model === "upstream-broken-body") {
        stats.brokenBodyCalls += 1;
        const sock = res.socket;
        if (sock && !sock.destroyed) {
          sock.write(
            'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 512\r\nConnection: close\r\n\r\n{"partial":',
          );
          sock.destroy();
          return;
        }
      }

      stats.okCalls += 1;
      const payload = Buffer.from(
        JSON.stringify({
          id: "chatcmpl-chaos-01",
          object: "chat.completion",
          model: body?.model ?? "unknown",
          choices: [
            {
              index: 0,
              message: {
                role: "assistant",
                content: `echo:${body?.model ?? "unknown"}:${body?.reasoning_effort ?? "none"}`,
              },
              finish_reason: "stop",
            },
          ],
        }),
        "utf8",
      );
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": String(payload.length),
      });
      res.end(payload);
    });
  });

  return { server, stats };
}

function httpCall({ port, method = "GET", path: reqPath, headers = {}, body = null, agent }) {
  return new Promise((resolve, reject) => {
    const bodyBuf =
      body === null || body === undefined
        ? null
        : Buffer.isBuffer(body)
          ? body
          : Buffer.from(String(body), "utf8");
    const reqHeaders = { ...headers };
    if (bodyBuf && reqHeaders["Content-Length"] === undefined) {
      reqHeaders["Content-Length"] = String(bodyBuf.length);
    }

    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        method,
        path: reqPath,
        headers: reqHeaders,
        agent,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const raw = Buffer.concat(chunks);
          const text = raw.toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // Non-JSON
          }
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            raw,
            text,
            json,
          });
        });
        res.on("error", reject);
      },
    );
    req.on("error", reject);
    if (bodyBuf) {
      req.write(bodyBuf);
    }
    req.end();
  });
}

function runSqliteIntegrityCheck(dbPath) {
  const pyScript = `
import json, sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
cur = conn.cursor()
integrity = [r[0] for r in cur.execute("PRAGMA integrity_check").fetchall()]
counts = {}
for tbl in ("stream_logs", "config_snapshots", "probe_heartbeats", "metrics_history"):
    counts[tbl] = cur.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
conn.close()
print(json.dumps({"integrity": integrity, "counts": counts}))
`;
  const out = execFileSync("python3", ["-c", pyScript, dbPath], {
    encoding: "utf8",
    timeout: 15_000,
  });
  return JSON.parse(out.trim());
}

async function runChaosSoak({ durationMs, jsonOutput }) {
  const log = jsonOutput ? (...a) => console.error(...a) : (...a) => console.log(...a);
  assert(fs.existsSync(CARDO_BIN), `Missing release binary: ${CARDO_BIN}`);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cardo-chaos-"));
  const secretsDir = path.join(tmpDir, "secrets");
  fs.mkdirSync(secretsDir, { mode: 0o700 });
  const dataDir = path.join(tmpDir, "data");

  const adminToken = "chaos-admin-bearer-token-0123456789abcdef";
  const probeHmacSecret = "chaos-probe-hmac-secret-0123456789abcdef";
  const staticBearer = "chaos-static-bearer-token-abcdef012345";
  const fakeSecretToken = `${FAKE_OPENAI_PREFIX}chaossecret1234567890abcdef`;
  const fakeEmail = ["chaos-user", "example.com"].join("@");
  const fakeKvSecret = "chaoskvsecretvalue987";

  const forbiddenSecrets = [
    adminToken,
    probeHmacSecret,
    staticBearer,
    fakeSecretToken,
    `${FAKE_OPENAI_PREFIX}chaossecret`,
    fakeEmail,
    fakeKvSecret,
  ];

  const adminTokenFile = path.join(secretsDir, "admin.token");
  const probeHmacFile = path.join(secretsDir, "probe-hmac.key");
  fs.writeFileSync(adminTokenFile, `${adminToken}\n`, { mode: 0o600 });
  fs.writeFileSync(probeHmacFile, `${probeHmacSecret}\n`, { mode: 0o600 });

  const mockMcp = createChaosMockMcpServer();
  const mockModels = createChaosMockModelServer();
  const sharedAgent = new http.Agent({ keepAlive: true, maxSockets: 96 });
  let cardoProc = null;
  let cardoStderr = "";
  let shuttingDown = false;
  let unexpectedExit = null;

  const cleanup = async () => {
    sharedAgent.destroy();
    mockMcp.destroyTimers();
    await terminateProcess(cardoProc);
    await closeServer(mockMcp.server);
    await closeServer(mockModels.server);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  };

  process.on("SIGINT", async () => {
    await cleanup();
    process.exit(130);
  });
  process.on("SIGTERM", async () => {
    await cleanup();
    process.exit(143);
  });

  try {
    const mockMcpPort = await listenServer(mockMcp.server);
    const mockModelsPort = await listenServer(mockModels.server);
    const cardoPort = await reserveLoopbackPort();

    const baseCfgParams = {
      cardoPort,
      dataDir,
      adminTokenFile,
      probeHmacFile,
      mockMcpPort,
      mockModelsPort,
    };
    const configPath = path.join(tmpDir, "cardo.yaml");
    fs.writeFileSync(configPath, buildChaosConfigYaml(baseCfgParams), { mode: 0o600 });

    const cardoEnv = cleanEnv({
      CARDO_DESKTOP_BEARER: staticBearer,
    });

    log(
      `[boot] Spawning target/release/cardo on 127.0.0.1:${cardoPort} for ${(durationMs / 1000).toFixed(1)}s 5-vector chaos soak...`,
    );
    cardoProc = spawn(CARDO_BIN, ["--config", configPath], {
      env: cardoEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    cardoProc.stderr.on("data", (chunk) => {
      cardoStderr += chunk.toString("utf8");
    });
    cardoProc.on("exit", (code, sig) => {
      if (!shuttingDown && !unexpectedExit) {
        unexpectedExit = { code, sig };
      }
    });

    const healthInit = await waitForHealthz(cardoPort);
    assert.equal(healthInit.modules_healthy, true, "all 8 Bagua modules must be healthy");
    assert.equal(healthInit.active_streams, 0, "initial active_streams must be 0");
    const rssStartup = readProcMemoryKiB(cardoProc.pid);

    // Shared failure / anomaly counters across all 5 vectors
    const anomalies = {
      http_500: 0,
      unexpected_status: 0,
      transport_errors: 0,
      secret_leaks: 0,
      samples: [],
    };
    const recordAnomaly = (kind, detail) => {
      anomalies[kind] += 1;
      if (anomalies.samples.length < 15) {
        anomalies.samples.push(`${kind}: ${detail}`);
      }
    };

    const vecA = { total: 0, ok_200: 0, blocked_403: 0, prune_checked: 0 };
    const vecB = { total: 0, ok_200: 0, denied_403: 0, broken_502: 0 };
    const vecC = { opened: 0, aborted_mid_stream: 0, completed_full: 0, chunks_seen: 0 };
    const vecD = {
      api_reads: 0,
      probe_heartbeats: 0,
      probe_log_batches: 0,
      probe_logs_ingested: 0,
    };
    const vecE = { plans: 0, applies: 0, rollbacks: 0, cycles_completed: 0 };

    const soakStart = performance.now();
    const deadline = Date.now() + durationMs;

    // Periodic RSS sampler during the chaos storm
    let peakRssKiB = rssStartup.rssKiB ?? 0;
    const rssSampler = setInterval(() => {
      if (cardoProc && cardoProc.exitCode === null) {
        try {
          const m = readProcMemoryKiB(cardoProc.pid);
          if (m.rssKiB !== null && m.rssKiB > peakRssKiB) {
            peakRssKiB = m.rssKiB;
          }
        } catch {
          // Process may have exited
        }
      }
    }, 500);

    // Pre-built request payloads for Vector A
    const mcpHeaders = {
      Authorization: `Bearer ${staticBearer}`,
      "Content-Type": "application/json",
      "x-nmem-space-protocol": "exact-v1",
    };
    const mcpListBody = Buffer.from(
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      "utf8",
    );
    const mcpAllowSearchBody = Buffer.from(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "memory_search", arguments: { query: "chaos-ping" } },
      }),
      "utf8",
    );
    const mcpAllowGetBody = Buffer.from(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "memory_get", arguments: { id: "m-1" } },
      }),
      "utf8",
    );
    const mcpBlockedBodies = ["memory_delete", "memory_add", "admin_debug_dump"].map((name, idx) =>
      Buffer.from(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 10 + idx,
          method: "tools/call",
          params: { name, arguments: {} },
        }),
        "utf8",
      ),
    );

    // Vector A: 24 concurrent MCP proxy workers (guaranteed >= 1,500 reqs)
    const runVectorA = async () => {
      const workers = Array.from({ length: 24 }, async (_, wid) => {
        let iter = 0;
        while (Date.now() < deadline || vecA.total < 1500) {
          const op = (iter + wid) % 4;
          iter += 1;
          try {
            if (op === 0) {
              const resp = await httpCall({
                port: cardoPort,
                method: "POST",
                path: "/mcp/nmem-readonly",
                headers: mcpHeaders,
                body: mcpListBody,
                agent: sharedAgent,
              });
              vecA.total += 1;
              if (resp.status === 200) {
                vecA.ok_200 += 1;
                if (resp.json?.result?.tools?.length !== 5) {
                  recordAnomaly("unexpected_status", `vecA tools/list count=${resp.json?.result?.tools?.length}`);
                } else {
                  vecA.prune_checked += 1;
                }
              } else if (resp.status >= 500) {
                recordAnomaly("http_500", `vecA tools/list status=${resp.status}`);
              } else {
                recordAnomaly("unexpected_status", `vecA tools/list status=${resp.status}`);
              }
            } else if (op === 1 || op === 3) {
              const resp = await httpCall({
                port: cardoPort,
                method: "POST",
                path: "/mcp/nmem-readonly",
                headers: mcpHeaders,
                body: op === 1 ? mcpAllowSearchBody : mcpAllowGetBody,
                agent: sharedAgent,
              });
              vecA.total += 1;
              if (resp.status === 200) {
                vecA.ok_200 += 1;
              } else if (resp.status >= 500) {
                recordAnomaly("http_500", `vecA allow call status=${resp.status}`);
              } else {
                recordAnomaly("unexpected_status", `vecA allow call status=${resp.status}`);
              }
            } else {
              const body = mcpBlockedBodies[(iter + wid) % mcpBlockedBodies.length];
              const resp = await httpCall({
                port: cardoPort,
                method: "POST",
                path: "/mcp/nmem-readonly",
                headers: mcpHeaders,
                body,
                agent: sharedAgent,
              });
              vecA.total += 1;
              if (
                resp.status === 403 &&
                resp.json?.error?.data?.err_class === "policy_blocked"
              ) {
                vecA.blocked_403 += 1;
              } else if (resp.status >= 500) {
                recordAnomaly("http_500", `vecA blocked call status=${resp.status}`);
              } else {
                recordAnomaly("unexpected_status", `vecA blocked call status=${resp.status}`);
              }
            }
          } catch (err) {
            recordAnomaly("transport_errors", `vecA: ${err.message ?? err}`);
          }
        }
      });
      await Promise.all(workers);
    };

    // Vector B: 8 concurrent /v1/chat/completions workers (200 ok, 403 effort deny, 502 broken body)
    const adminJsonHeaders = {
      Authorization: `Bearer ${adminToken}`,
      "Content-Type": "application/json",
    };
    const modelOkBody = Buffer.from(
      JSON.stringify({
        model: "cardo/chaos-fast",
        reasoning_effort: "medium",
        messages: [{ role: "user", content: "chaos-ok" }],
      }),
      "utf8",
    );
    const modelDenyBody = Buffer.from(
      JSON.stringify({
        model: "cardo/chaos-fast",
        reasoning_effort: "high",
        messages: [{ role: "user", content: "chaos-deny" }],
      }),
      "utf8",
    );
    const modelBrokenBody = Buffer.from(
      JSON.stringify({
        model: "cardo/chaos-broken",
        reasoning_effort: "low",
        messages: [{ role: "user", content: "chaos-broken" }],
      }),
      "utf8",
    );

    const runVectorB = async () => {
      const workers = Array.from({ length: 8 }, async (_, wid) => {
        let iter = 0;
        while (Date.now() < deadline) {
          const op = (iter + wid) % 3;
          iter += 1;
          try {
            if (op === 0) {
              const resp = await httpCall({
                port: cardoPort,
                method: "POST",
                path: "/v1/chat/completions",
                headers: adminJsonHeaders,
                body: modelOkBody,
                agent: sharedAgent,
              });
              vecB.total += 1;
              if (resp.status === 200 && resp.json?.model === "upstream-fast-v1") {
                vecB.ok_200 += 1;
              } else if (resp.status >= 500) {
                recordAnomaly("http_500", `vecB ok model status=${resp.status}`);
              } else {
                recordAnomaly("unexpected_status", `vecB ok model status=${resp.status}`);
              }
            } else if (op === 1) {
              const resp = await httpCall({
                port: cardoPort,
                method: "POST",
                path: "/v1/chat/completions",
                headers: adminJsonHeaders,
                body: modelDenyBody,
                agent: sharedAgent,
              });
              vecB.total += 1;
              if (
                resp.status === 403 &&
                resp.json?.error?.err_class === "policy_blocked"
              ) {
                vecB.denied_403 += 1;
              } else if (resp.status >= 500) {
                recordAnomaly("http_500", `vecB denied effort status=${resp.status}`);
              } else {
                recordAnomaly("unexpected_status", `vecB denied effort status=${resp.status}`);
              }
            } else {
              const resp = await httpCall({
                port: cardoPort,
                method: "POST",
                path: "/v1/chat/completions",
                headers: adminJsonHeaders,
                body: modelBrokenBody,
                agent: sharedAgent,
              });
              vecB.total += 1;
              if (
                resp.status === 502 &&
                resp.json?.error?.err_class === "upstream_error"
              ) {
                vecB.broken_502 += 1;
              } else if (resp.status === 500) {
                recordAnomaly("http_500", `vecB broken model returned 500 instead of 502`);
              } else {
                recordAnomaly("unexpected_status", `vecB broken model status=${resp.status}`);
              }
            }
          } catch (err) {
            recordAnomaly("transport_errors", `vecB: ${err.message ?? err}`);
          }
        }
      });
      await Promise.all(workers);
    };

    // Vector C: 8 concurrent SSE stream clients randomly aborting mid-stream
    const sseReqBody = Buffer.from(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 777,
        method: "tools/call",
        params: { name: "memory_search", arguments: { stream: true } },
      }),
      "utf8",
    );

    const openOneSseStream = (shouldAbort, abortAfterMs) =>
      new Promise((resolve) => {
        let intentionallyAborted = false;
        let settled = false;
        let timer = null;
        const safetyTimer = setTimeout(() => {
          if (!settled) {
            recordAnomaly("transport_errors", "vecC SSE stream exceeded 5s safety timeout");
            intentionallyAborted = true;
            req.destroy();
            finish();
          }
        }, 5_000);
        const finish = () => {
          if (settled) return;
          settled = true;
          if (timer) clearTimeout(timer);
          clearTimeout(safetyTimer);
          resolve();
        };

        const req = http.request(
          {
            hostname: "127.0.0.1",
            port: cardoPort,
            method: "POST",
            path: "/mcp/nmem-readonly",
            agent: false,
            headers: {
              Authorization: `Bearer ${staticBearer}`,
              "Content-Type": "application/json",
              Accept: "text/event-stream",
              "Content-Length": String(sseReqBody.length),
            },
          },
          (res) => {
            if (res.statusCode !== 200) {
              if ((res.statusCode ?? 0) >= 500) {
                recordAnomaly("http_500", `vecC SSE status=${res.statusCode}`);
              } else {
                recordAnomaly("unexpected_status", `vecC SSE status=${res.statusCode}`);
              }
              res.resume();
              res.on("end", finish);
              return;
            }
            vecC.opened += 1;

            if (shouldAbort) {
              timer = setTimeout(() => {
                intentionallyAborted = true;
                vecC.aborted_mid_stream += 1;
                req.destroy();
                finish();
              }, abortAfterMs);
            }

            let chunksOnThisStream = 0;
            res.on("data", (chunk) => {
              chunksOnThisStream += 1;
              vecC.chunks_seen += 1;
              const txt = chunk.toString("utf8");
              if (txt.includes("memory_delete")) {
                recordAnomaly("unexpected_status", "vecC SSE tools/list rewrite leaked memory_delete");
              }
              // Occasionally abort immediately right after the 1st or 2nd chunk
              if (shouldAbort && chunksOnThisStream >= 2 && abortAfterMs <= 40) {
                if (!intentionallyAborted) {
                  intentionallyAborted = true;
                  vecC.aborted_mid_stream += 1;
                  req.destroy();
                  finish();
                }
              }
            });
            res.on("end", () => {
              if (!intentionallyAborted) {
                vecC.completed_full += 1;
              }
              finish();
            });
            res.on("close", finish);
            res.on("error", (err) => {
              if (!intentionallyAborted) {
                recordAnomaly("transport_errors", `vecC res error: ${err.message ?? err}`);
              }
              finish();
            });
          },
        );
        req.on("error", (err) => {
          if (!intentionallyAborted) {
            recordAnomaly("transport_errors", `vecC req error: ${err.message ?? err}`);
          }
          finish();
        });
        req.write(sseReqBody);
        req.end();
      });

    const runVectorC = async () => {
      const workers = Array.from({ length: 8 }, async (_, wid) => {
        let iter = 0;
        while (Date.now() < deadline) {
          iter += 1;
          const shouldAbort = (iter + wid) % 4 !== 0; // 75% mid-stream aborts, 25% full completion
          const abortDelayMs = 15 + ((iter * 37 + wid * 19) % 110);
          await openOneSseStream(shouldAbort, abortDelayMs);
        }
      });
      await Promise.all(workers);
    };

    // Vector D: 8 concurrent workers (4 /api/* readers + 4 HMAC-signed /api/probe/* writers)
    const adminAuthHeaders = { Authorization: `Bearer ${adminToken}` };
    const readPaths = [
      "/api/hub",
      "/api/network",
      "/api/ai-connect",
      "/api/logs?limit=50",
      "/api/logs?only_errors=true&source=ai_pipe&limit=50",
      "/api/diagnostics",
    ];

    const runVectorD = async () => {
      const readers = Array.from({ length: 4 }, async (_, wid) => {
        let iter = 0;
        while (Date.now() < deadline) {
          const p = readPaths[(iter + wid) % readPaths.length];
          iter += 1;
          try {
            const resp = await httpCall({
              port: cardoPort,
              method: "GET",
              path: p,
              headers: adminAuthHeaders,
              agent: sharedAgent,
            });
            if (resp.status === 200 && resp.json?.ok === true) {
              vecD.api_reads += 1;
              for (const secret of forbiddenSecrets) {
                if (resp.text.includes(secret)) {
                  recordAnomaly("secret_leaks", `vecD ${p} leaked forbidden secret`);
                  break;
                }
              }
            } else if (resp.status >= 500) {
              recordAnomaly("http_500", `vecD GET ${p} status=${resp.status}`);
            } else {
              recordAnomaly("unexpected_status", `vecD GET ${p} status=${resp.status}`);
            }
          } catch (err) {
            recordAnomaly("transport_errors", `vecD reader ${p}: ${err.message ?? err}`);
          }
          await sleep(15);
        }
      });

      const writers = Array.from({ length: 4 }, async (_, wid) => {
        let seq = 0;
        while (Date.now() < deadline) {
          seq += 1;
          const nowTs = Math.floor(Date.now() / 1000);
          const nonce = `chaos-w${wid}-s${seq}-${Date.now()}`;
          try {
            if (seq % 2 === 1) {
              const hbBuf = Buffer.from(
                JSON.stringify({
                  node_id: "edge-chaos-01",
                  hostname: "edge-chaos-01",
                  role: "relay",
                  tailscale_ip: "100.64.0.88",
                  cpu_cores: 2,
                  cpu_user_pct: 4.5,
                  cpu_system_pct: 1.2,
                  cpu_steal_pct: 0.2,
                  mem_used_mib: 96,
                  mem_total_mib: 512,
                  mem_avail_mib: 416,
                  load_1m: 0.12,
                  uptime_secs: 7200 + seq,
                  rss_kib: 4096,
                  disks: [],
                  services: [],
                  timestamp: new Date().toISOString(),
                }),
                "utf8",
              );
              const sig = signProbeHmac(probeHmacSecret, nowTs, nonce, hbBuf);
              const resp = await httpCall({
                port: cardoPort,
                method: "POST",
                path: "/api/probe/heartbeat",
                headers: {
                  "Content-Type": "application/json",
                  "X-Cardo-Node": "edge-chaos-01",
                  "X-Cardo-Timestamp": String(nowTs),
                  "X-Cardo-Nonce": nonce,
                  "X-Cardo-Signature": sig,
                },
                body: hbBuf,
                agent: sharedAgent,
              });
              if (resp.status === 200 && resp.json?.ok === true) {
                vecD.probe_heartbeats += 1;
              } else if (resp.status >= 500) {
                recordAnomaly("http_500", `vecD probe/heartbeat status=${resp.status}`);
              } else {
                recordAnomaly("unexpected_status", `vecD probe/heartbeat status=${resp.status}`);
              }
            } else {
              const nowIso = new Date().toISOString();
              const logsBuf = Buffer.from(
                JSON.stringify({
                  node_id: "edge-chaos-01",
                  sent_at: nowIso,
                  records: [
                    {
                      ts: nowIso,
                      service: "sing-box",
                      severity: "warn",
                      message: `chaos probe auth Authorization: Bearer ${fakeSecretToken} user=${fakeEmail} token=${fakeKvSecret}`,
                    },
                    {
                      ts: nowIso,
                      service: "sing-box",
                      severity: "ok",
                      message: `chaos probe heartbeat seq=${seq} ok`,
                    },
                  ],
                }),
                "utf8",
              );
              const sig = signProbeHmac(probeHmacSecret, nowTs, nonce, logsBuf);
              const resp = await httpCall({
                port: cardoPort,
                method: "POST",
                path: "/api/probe/logs",
                headers: {
                  "Content-Type": "application/json",
                  "X-Cardo-Node": "edge-chaos-01",
                  "X-Cardo-Timestamp": String(nowTs),
                  "X-Cardo-Nonce": nonce,
                  "X-Cardo-Signature": sig,
                },
                body: logsBuf,
                agent: sharedAgent,
              });
              if (resp.status === 200 && resp.json?.ok === true) {
                vecD.probe_log_batches += 1;
                vecD.probe_logs_ingested += resp.json?.data?.ingested ?? 0;
              } else if (resp.status >= 500) {
                recordAnomaly("http_500", `vecD probe/logs status=${resp.status}`);
              } else {
                recordAnomaly("unexpected_status", `vecD probe/logs status=${resp.status}`);
              }
            }
          } catch (err) {
            recordAnomaly("transport_errors", `vecD writer: ${err.message ?? err}`);
          }
          await sleep(25);
        }
      });

      await Promise.all([...readers, ...writers]);
    };

    // Vector E: Live POST /api/control/{plan,apply,rollback} hot-swaps DURING Vectors A–D
    const runVectorE = async () => {
      let rev = 0;
      await sleep(350); // Let Vectors A–D reach full concurrency first
      while (Date.now() < deadline - 600) {
        rev += 1;
        try {
          const proposedYaml = buildChaosConfigYaml({
            ...baseCfgParams,
            extraServiceId: `svc-chaos-rev-${rev}`,
          });
          const planResp = await httpCall({
            port: cardoPort,
            method: "POST",
            path: "/api/control/plan",
            headers: adminJsonHeaders,
            body: JSON.stringify({ yaml: proposedYaml }),
            agent: sharedAgent,
          });
          if (planResp.status !== 200 || planResp.json?.ok !== true) {
            recordAnomaly(
              planResp.status >= 500 ? "http_500" : "unexpected_status",
              `vecE plan rev=${rev} status=${planResp.status} body=${planResp.text.slice(0, 140)}`,
            );
            await sleep(250);
            continue;
          }
          vecE.plans += 1;
          const planId = planResp.json.data.plan_id;

          const applyResp = await httpCall({
            port: cardoPort,
            method: "POST",
            path: "/api/control/apply",
            headers: adminJsonHeaders,
            body: JSON.stringify({ plan_id: planId }),
            agent: sharedAgent,
          });
          if (
            applyResp.status !== 200 ||
            applyResp.json?.ok !== true ||
            applyResp.json?.data?.rolled_back_on_error !== false
          ) {
            recordAnomaly(
              applyResp.status >= 500 ? "http_500" : "unexpected_status",
              `vecE apply rev=${rev} status=${applyResp.status} body=${applyResp.text.slice(0, 140)}`,
            );
            await sleep(250);
            continue;
          }
          vecE.applies += 1;

          await sleep(220);

          const rbResp = await httpCall({
            port: cardoPort,
            method: "POST",
            path: "/api/control/rollback",
            headers: adminJsonHeaders,
            body: "{}",
            agent: sharedAgent,
          });
          if (rbResp.status !== 200 || rbResp.json?.ok !== true) {
            recordAnomaly(
              rbResp.status >= 500 ? "http_500" : "unexpected_status",
              `vecE rollback rev=${rev} status=${rbResp.status} body=${rbResp.text.slice(0, 140)}`,
            );
          } else {
            vecE.rollbacks += 1;
            vecE.cycles_completed += 1;
          }
          await sleep(220);
        } catch (err) {
          recordAnomaly("transport_errors", `vecE rev=${rev}: ${err.message ?? err}`);
        }
      }
    };

    // Launch all 5 chaos vectors concurrently!
    await Promise.all([
      runVectorA(),
      runVectorB(),
      runVectorC(),
      runVectorD(),
      runVectorE(),
    ]);
    clearInterval(rssSampler);
    const soakElapsedMs = performance.now() - soakStart;

    // Settle window (<= 2,000 ms) verifying zero active_streams leak
    const settleStart = performance.now();
    let finalHealth = null;
    while (performance.now() - settleStart <= 2_000) {
      const hz = await httpCall({ port: cardoPort, path: "/healthz", agent: sharedAgent });
      assert.equal(hz.status, 200, `post-chaos /healthz expected 200, got ${hz.status}`);
      finalHealth = hz.json?.data;
      if (finalHealth?.active_streams === 0) break;
      await sleep(50);
    }
    const settleMs = performance.now() - settleStart;
    const rssPostChaos = readProcMemoryKiB(cardoProc.pid);
    if (rssPostChaos.rssKiB !== null && rssPostChaos.rssKiB > peakRssKiB) {
      peakRssKiB = rssPostChaos.rssKiB;
    }

    // Post-chaos live API + diagnostics + secret-leak + zero-duplicate checks
    const finalLogsResp = await httpCall({
      port: cardoPort,
      path: "/api/logs?limit=200",
      headers: adminAuthHeaders,
      agent: sharedAgent,
    });
    assert.equal(finalLogsResp.status, 200, `/api/logs post-chaos expected 200, got ${finalLogsResp.status}`);
    assert.equal(finalLogsResp.json?.ok, true, "/api/logs post-chaos ok must be true");

    const finalDiagResp = await httpCall({
      port: cardoPort,
      path: "/api/diagnostics",
      headers: adminAuthHeaders,
      agent: sharedAgent,
    });
    assert.equal(
      finalDiagResp.status,
      200,
      `/api/diagnostics post-chaos expected 200, got ${finalDiagResp.status}`,
    );
    assert.equal(finalDiagResp.json?.ok, true, "/api/diagnostics post-chaos ok must be true");

    for (const [label, text] of [
      ["/api/logs", finalLogsResp.text],
      ["/api/diagnostics", finalDiagResp.text],
    ]) {
      for (const secret of forbiddenSecrets) {
        if (text.includes(secret)) {
          recordAnomaly("secret_leaks", `post-chaos ${label} leaked secret`);
        }
      }
    }

    const diagAlerts = finalDiagResp.json?.data?.alerts ?? [];
    const dupAlerts = diagAlerts.length - new Set(diagAlerts.map((a) => a.id)).size;
    const diagErrIds = (finalDiagResp.json?.data?.recent_errors ?? [])
      .map((e) => e.id)
      .filter((id) => id !== null && id !== undefined);
    const dupErrors = diagErrIds.length - new Set(diagErrIds).size;

    // Verify clean graceful SIGTERM exit with exit code 0 within drain timeout
    sharedAgent.destroy();
    shuttingDown = true;
    const sigtermStart = performance.now();
    const gracefulExit = await new Promise((resolve) => {
      if (cardoProc.exitCode !== null) {
        resolve({ code: cardoProc.exitCode, sig: null, timedOut: false });
        return;
      }
      const timeout = setTimeout(() => {
        resolve({ code: null, sig: null, timedOut: true });
      }, 6_000);
      cardoProc.once("exit", (code, sig) => {
        clearTimeout(timeout);
        resolve({ code, sig, timedOut: false });
      });
      cardoProc.kill("SIGTERM");
    });
    const sigtermMs = performance.now() - sigtermStart;
    const exitedCleanly =
      !gracefulExit.timedOut && gracefulExit.code === 0 && gracefulExit.sig === null;

    // Post-shutdown SQLite PRAGMA integrity_check + raw DB secret leak scan
    const dbPath = path.join(dataDir, "cardo.db");
    const sqliteCheck = runSqliteIntegrityCheck(dbPath);
    const sqliteIntegrityOk =
      Array.isArray(sqliteCheck.integrity) &&
      sqliteCheck.integrity.length === 1 &&
      sqliteCheck.integrity[0] === "ok";

    const dbRawText = fs.readFileSync(dbPath).toString("latin1");
    let dbSecretLeaks = 0;
    for (const secret of forbiddenSecrets) {
      if (dbRawText.includes(secret)) {
        dbSecretLeaks += 1;
      }
    }

    const panicDetected = cardoStderr.includes("panicked at");
    const processAlivePostChaos = unexpectedExit === null;

    const assertions = {
      zero_panics_or_crashes: !panicDetected && processAlivePostChaos && finalHealth?.modules_healthy === true,
      zero_http_500: anomalies.http_500 === 0,
      zero_unexpected_status: anomalies.unexpected_status === 0,
      zero_transport_errors: anomalies.transport_errors === 0,
      zero_active_streams_leak: finalHealth?.active_streams === 0 && settleMs <= 2_000,
      zero_upstream_policy_or_header_leaks:
        mockMcp.stats.badHeaderLeaks === 0 &&
        mockMcp.stats.injectMissing === 0 &&
        mockMcp.stats.authLeaks === 0 &&
        mockMcp.stats.blockedToolLeaks === 0,
      bounded_rss_under_35mib:
        rssPostChaos.rssKiB !== null &&
        rssPostChaos.rssKiB < CARDO_RSS_BUDGET_KIB &&
        peakRssKiB < CARDO_RSS_BUDGET_KIB,
      sqlite_integrity_ok: sqliteIntegrityOk,
      zero_secret_leaks: anomalies.secret_leaks === 0 && dbSecretLeaks === 0,
      zero_duplicate_diagnostics: dupAlerts === 0 && dupErrors === 0,
      graceful_sigterm_exit_0: exitedCleanly,
      vector_a_min_1500: vecA.total >= 1500,
      vector_e_hotswaps_executed: vecE.cycles_completed >= 1,
    };

    const allPassed = Object.values(assertions).every(Boolean);

    const report = {
      git_sha: getGitSha(),
      timestamp: new Date().toISOString(),
      passed: allPassed,
      soak_duration_ms: round2(soakElapsedMs),
      settle_ms: round2(settleMs),
      sigterm_exit_ms: round2(sigtermMs),
      sigterm_exit_code: gracefulExit.code,
      vectors: {
        a_mcp_proxy: vecA,
        b_v1_models: vecB,
        c_sse_aborts: vecC,
        d_api_and_probe: vecD,
        e_control_hotswaps: vecE,
      },
      upstream_checks: {
        mcp: mockMcp.stats,
        models: mockModels.stats,
      },
      health_after: {
        modules_healthy: finalHealth?.modules_healthy ?? false,
        active_streams: finalHealth?.active_streams ?? -1,
        dropped_events: finalHealth?.dropped_events ?? -1,
      },
      memory: {
        startup_rss_kib: rssStartup.rssKiB,
        peak_rss_kib: peakRssKiB,
        post_chaos_rss_kib: rssPostChaos.rssKiB,
        hwm_kib: rssPostChaos.hwmKiB,
        threads: rssPostChaos.threads,
        budget_kib: CARDO_RSS_BUDGET_KIB,
      },
      sqlite: {
        integrity: sqliteCheck.integrity,
        row_counts: sqliteCheck.counts,
        dup_alerts: dupAlerts,
        dup_errors: dupErrors,
        db_secret_leaks: dbSecretLeaks,
      },
      anomalies,
      assertions,
    };

    if (jsonOutput) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`\n=== Cardo 5-Vector Chaos & Soak Stability Report (commit ${report.git_sha}) ===`);
      console.log(
        `Duration: ${(soakElapsedMs / 1000).toFixed(2)}s · Settle: ${settleMs.toFixed(0)}ms · SIGTERM exit: ${sigtermMs.toFixed(0)}ms (code=${gracefulExit.code})`,
      );
      console.log(
        `  Vector A (24 MCP workers)   : total=${vecA.total} (200=${vecA.ok_200}, 403_blocked=${vecA.blocked_403}, pruned_16_to_5=${vecA.prune_checked})`,
      );
      console.log(
        `  Vector B (8 /v1 workers)    : total=${vecB.total} (200=${vecB.ok_200}, 403_effort=${vecB.denied_403}, 502_broken=${vecB.broken_502})`,
      );
      console.log(
        `  Vector C (8 SSE clients)    : opened=${vecC.opened} (mid_stream_aborts=${vecC.aborted_mid_stream}, completed=${vecC.completed_full}, chunks=${vecC.chunks_seen})`,
      );
      console.log(
        `  Vector D (8 API/Probe)      : api_reads=${vecD.api_reads}, heartbeats=${vecD.probe_heartbeats}, log_batches=${vecD.probe_log_batches} (ingested=${vecD.probe_logs_ingested})`,
      );
      console.log(
        `  Vector E (Live hot-swaps)   : plans=${vecE.plans}, applies=${vecE.applies}, rollbacks=${vecE.rollbacks} (full_cycles=${vecE.cycles_completed})`,
      );
      console.log(
        `  Health & Pulses             : active_streams=${report.health_after.active_streams}, dropped_events=${report.health_after.dropped_events}, modules_healthy=${report.health_after.modules_healthy}`,
      );
      console.log(
        `  Memory (budget < 35 MiB)    : startup=${fmtKiB(rssStartup.rssKiB)}, peak=${fmtKiB(peakRssKiB)}, post=${fmtKiB(rssPostChaos.rssKiB)}, HWM=${fmtKiB(rssPostChaos.hwmKiB)}, threads=${rssPostChaos.threads}`,
      );
      console.log(
        `  SQLite Integrity            : PRAGMA integrity_check=${JSON.stringify(sqliteCheck.integrity)} · rows=${JSON.stringify(sqliteCheck.counts)}`,
      );
      console.log(
        `  Anomalies                   : http_500=${anomalies.http_500}, unexpected_status=${anomalies.unexpected_status}, transport_errors=${anomalies.transport_errors}, secret_leaks=${anomalies.secret_leaks + dbSecretLeaks}`,
      );
      if (anomalies.samples.length > 0) {
        console.log(`  Anomaly samples             : ${anomalies.samples.join(" | ")}`);
      }
      console.log(`  Verdict                     : ${allPassed ? "PASS (ALL STABILITY ASSERTIONS MET)" : "FAIL"}`);
    }

    if (!allPassed) {
      const failed = Object.entries(assertions)
        .filter(([, ok]) => !ok)
        .map(([k]) => k);
      throw new Error(
        `Chaos stability assertions failed: ${failed.join(", ")}\nAnomalies: ${JSON.stringify(anomalies)}\nStderr:\n${cardoStderr}`,
      );
    }
  } finally {
    await cleanup();
  }
}

const opts = parseArgs(process.argv.slice(2));
runChaosSoak(opts).catch((err) => {
  console.error("\n[FAIL] Cardo chaos stability harness failed:");
  console.error(err);
  process.exit(1);
});
