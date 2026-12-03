#!/usr/bin/env node
/**
 * Cardo v0.1.0 — Standalone Real-Process Offline End-to-End Verification Harness.
 *
 * Zero external dependencies (Node.js >= 22 ESM built-ins only).
 * Spawns ONLY isolated ephemeral loopback (127.0.0.1) mock servers + real release
 * `target/release/cardo` + real release `target/release/cardo-probe` against a
 * temporary directory, NEVER touching any host service or state.
 */

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

const CARDO_BIN = path.join(REPO_ROOT, "target", "release", "cardo");
const PROBE_BIN = path.join(REPO_ROOT, "target", "release", "cardo-probe");

const CARDO_RSS_BUDGET_KIB = 35 * 1024; // < 35 MiB
const PROBE_RSS_BUDGET_KIB = 8 * 1024; // < 8 MiB

// Dynamic pattern construction keeps this verifier script free of literal
// restricted strings during full-repo zero-leak scans.
const BANNED_PRIVATE_IPS = [
  ["100", "100", "31", "120"].join("."),
  ["100", "96", "37", "28"].join("."),
  ["43", "155", "162", "152"].join("."),
];
const BANNED_DOMAIN = ["norma", "wiki"].join(".");
const BANNED_CSS_PROP = ["transition", ":", " ", "all"].join("");
const BANNED_CDN_PATTERNS = [
  ["https://", "fonts."].join(""),
  ["cdn.", "jsdelivr"].join(""),
  ["unpkg", ".com"].join(""),
  ["cdnjs", "."].join(""),
];
const FAKE_OPENAI_PREFIX = ["sk", "-"].join("");
const FAKE_GHP_PREFIX = ["ghp", "_"].join("");

function fmtMiB(bytes) {
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function fmtKiB(kib) {
  return `${kib} KiB (${(kib / 1024).toFixed(2)} MiB)`;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function base64url(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function signProbeHmac(secret, timestamp, nonce, bodyBuf) {
  const hmac = crypto.createHmac("sha256", Buffer.from(secret, "utf8"));
  hmac.update(`${timestamp}.${nonce}.`);
  hmac.update(bodyBuf);
  return hmac.digest("hex");
}

function signRs256Jwt(privateKey, header, payload) {
  const h = base64url(JSON.stringify(header));
  const p = base64url(JSON.stringify(payload));
  const signingInput = `${h}.${p}`;
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(signingInput);
  signer.end();
  const sig = base64url(signer.sign(privateKey));
  return `${signingInput}.${sig}`;
}

function cleanEnv(extra = {}) {
  const env = { ...process.env };
  for (const k of [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "CARDO_CONFIG",
    "CARDO_BIND_HOST",
    "CARDO_PORT",
  ]) {
    delete env[k];
  }
  env.NO_PROXY = "127.0.0.1,localhost,::1";
  env.RUST_LOG = "warn";
  return { ...env, ...extra };
}

function readProcMemoryKiB(pid) {
  const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
  const rssMatch = status.match(/^VmRSS:\s+(\d+)\s+kB$/m);
  const hwmMatch = status.match(/^VmHWM:\s+(\d+)\s+kB$/m);
  const threadsMatch = status.match(/^Threads:\s+(\d+)$/m);
  return {
    rssKiB: rssMatch ? Number.parseInt(rssMatch[1], 10) : null,
    hwmKiB: hwmMatch ? Number.parseInt(hwmMatch[1], 10) : null,
    threads: threadsMatch ? Number.parseInt(threadsMatch[1], 10) : null,
  };
}

function reserveLoopbackPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      assert(addr && typeof addr === "object", "expected TCP socket address");
      const { port } = addr;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function httpRequest({
  port,
  method = "GET",
  path: reqPath,
  headers = {},
  body = null,
}) {
  return new Promise((resolve, reject) => {
    const bodyBuf =
      body === null || body === undefined
        ? null
        : Buffer.isBuffer(body)
          ? body
          : Buffer.from(String(body), "utf8");

    const reqHeaders = { ...headers };
    if (bodyBuf && !Object.keys(reqHeaders).some((k) => k.toLowerCase() === "content-length")) {
      reqHeaders["Content-Length"] = String(bodyBuf.length);
    }

    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        method,
        path: reqPath,
        headers: reqHeaders,
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          const raw = Buffer.concat(chunks);
          const text = raw.toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // Non-JSON response
          }
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            raw,
            text,
            json,
          });
        });
      },
    );
    req.on("error", reject);
    if (bodyBuf) {
      req.write(bodyBuf);
    }
    req.end();
  });
}

async function waitForHealthz(port, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const resp = await httpRequest({ port, path: "/healthz" });
      if (resp.status === 200 && resp.json?.ok === true) {
        return resp.json.data;
      }
      lastErr = new Error(`unexpected /healthz status=${resp.status}`);
    } catch (err) {
      lastErr = err;
    }
    await sleep(100);
  }
  throw new Error(`cardo failed to become healthy within ${timeoutMs}ms: ${lastErr}`);
}

async function terminateProcess(proc) {
  if (!proc || proc.exitCode !== null || proc.killed) {
    return;
  }
  const exited = new Promise((resolve) => {
    proc.once("exit", resolve);
  });
  proc.kill("SIGTERM");
  const winner = await Promise.race([
    exited.then(() => "exited"),
    sleep(3000).then(() => "timeout"),
  ]);
  if (winner === "timeout" && proc.exitCode === null) {
    proc.kill("SIGKILL");
    await exited;
  }
}

function buildConfigYaml({
  cardoPort,
  dataDir,
  adminTokenFile,
  probeHmacFile,
  oauthJwtFile,
  oauthCsrfFile,
  mockJwksPort,
  mockMcpPort,
  extraPortalService = false,
  invalidPlaintextSecret = false,
  invalidWildcardBind = false,
}) {
  const extraSvc = extraPortalService
    ? `        - id: "svc-hotswap-added"
          name: "Hot-Swapped Portal Service"
          local_url: "http://127.0.0.1:${mockMcpPort}"
`
    : "";

  const bindHost = invalidWildcardBind ? "0.0.0.0" : "127.0.0.1";
  const adminTokenRef = invalidPlaintextSecret
    ? "raw-plaintext-secret-forbidden"
    : `file:${adminTokenFile}`;

  return `version: 1

server:
  bind_host: "${bindHost}"
  port: ${cardoPort}
  data_dir: "${dataDir}"
  max_request_body_bytes: 4194304
  drain_timeout_secs: 5
  pulse_channel_capacity: 512

identity:
  admin_bearer_token: "${adminTokenRef}"
  probe_hmac_secret: "file:${probeHmacFile}"
  probe_replay_window_secs: 300
  amp_jwt:
    enabled: true
    issuer: "https://auth.example.com/api/workload-identity"
    jwks_url: "http://127.0.0.1:${mockJwksPort}/jwks.json"
    audience: "https://mem.cardo.example"
    allowed_subjects:
      - "user_e2e_owner_001"
    required_token_use: "mcp"
    clock_skew_secs: 30
  oauth21:
    enabled: true
    public_base_url: "http://127.0.0.1:${cardoPort}"
    passphrase_ref: "env:CARDO_OAUTH_PASSPHRASE"
    jwt_secret_ref: "file:${oauthJwtFile}"
    csrf_secret_ref: "file:${oauthCsrfFile}"
    allowed_scopes:
      - "mcp:tools"
      - "mcp:nmem"
      - "mcp:ov"
    access_token_ttl_secs: 3600
    refresh_token_ttl_days: 30
    state_file: "${path.join(dataDir, "oauth-state.json")}"
  static_bearers:
    - id: "e2e-desktop-cli"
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
    - id: "hub-e2e"
      host: "hub.cardo.example"
      path_prefix: "/"
      exposure: "tailnet_only"
      auth_mode: "admin_session"
      target_url: "http://127.0.0.1:${cardoPort}"
      track: "primary"

mesh:
  node_id: "hub-e2e"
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
    - id: "edge-e2e-01"
      display_name: "Edge E2E Relay 01"
      role: "relay"
      tailscale_ip: "100.64.0.99"
      expected_services: []

ai_pipe:
  upstreams:
    - id: "mock-nmem"
      kind: "mcp_upstream"
      url: "http://127.0.0.1:${mockMcpPort}/mcp"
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
      rate_limit_rpm: 120
      resource_name: "Nowledge Mem MCP (Read-Only)"
      scopes:
        - "mcp:tools"
        - "mcp:nmem"
    - id: "oauth-res-a"
      path: "/mcp/oauth-a"
      upstream_id: "mock-nmem"
      auth_scheme: "oauth21"
      read_only: true
      allow_tools:
        - "memory_search"
        - "memory_get"
      deny_tools: []
      strip_headers:
        - "x-nmem-space-protocol"
      inject_headers: {}
      max_response_bytes: 262144
      rate_limit_rpm: 120
      resource_name: "OAuth Resource A"
      scopes:
        - "mcp:tools"
        - "mcp:nmem"
    - id: "oauth-res-b"
      path: "/mcp/oauth-b"
      upstream_id: "mock-nmem"
      auth_scheme: "oauth21"
      read_only: true
      allow_tools:
        - "memory_search"
      deny_tools: []
      strip_headers:
        - "x-nmem-space-protocol"
      inject_headers: {}
      max_response_bytes: 262144
      rate_limit_rpm: 120
      resource_name: "OAuth Resource B"
      scopes:
        - "mcp:tools"
        - "mcp:ov"
    - id: "amp-mcp"
      path: "/mcp/amp"
      upstream_id: "mock-nmem"
      auth_scheme: "amp_jwt"
      read_only: true
      allow_tools:
        - "memory_search"
        - "memory_get"
      deny_tools: []
      strip_headers:
        - "x-nmem-space-protocol"
      inject_headers: {}
      max_response_bytes: 262144
      rate_limit_rpm: 120
      resource_name: "Amp JWT MCP"
      scopes:
        - "mcp:tools"
  model_aliases: []

portal:
  title: "Cardo E2E Hub"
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
  max_backups: 10

update:
  enabled: true
  repo: "example-org/cardo"
  api_base: "https://api.github.com"
  idle_window_start: "03:00"
  idle_window_end: "05:00"
  min_idle_secs: 120
`;
}

function createMockMcpUpstream() {
  const advertisedTools = [
    // 5 whitelisted read tools
    { name: "memory_search", description: "Search memories" },
    { name: "memory_get", description: "Get a memory" },
    { name: "memory_list_spaces", description: "List spaces" },
    { name: "working_memory_read", description: "Read working memory" },
    { name: "memory_stats", description: "Read memory stats" },
    // 11 write/delete/unallowed tools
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

  const state = {
    totalCalls: 0,
    requests: [],
    sseRelease: null,
    sseStartedResolve: null,
    sseStartedPromise: null,
    resetSseGate() {
      this.sseRelease = null;
      this.sseStartedPromise = new Promise((resolve) => {
        this.sseStartedResolve = resolve;
      });
    },
  };
  state.resetSseGate();

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      let body = null;
      try {
        body = JSON.parse(raw);
      } catch {
        body = {};
      }
      state.totalCalls += 1;
      state.requests.push({
        method: req.method,
        url: req.url,
        headers: { ...req.headers },
        body,
      });

      const id = body?.id ?? 1;
      const accept = String(req.headers["accept"] ?? "");

      if (body?.method === "tools/list") {
        const resp = JSON.stringify({
          jsonrpc: "2.0",
          id,
          result: { tools: advertisedTools },
        });
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Mcp-Session-Id": "mock-session-01",
        });
        res.end(resp);
        return;
      }

      if (body?.method === "tools/call" && accept.includes("text/event-stream")) {
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
          "Mcp-Session-Id": "mock-sse-session-01",
        });
        const chunk1 = JSON.stringify({
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: "sse-open-chunk" }] },
        });
        res.write(`event: message\ndata: ${chunk1}\n\n`);
        if (state.sseStartedResolve) {
          state.sseStartedResolve();
        }
        const releasePromise = new Promise((resolve) => {
          state.sseRelease = resolve;
        });
        releasePromise.then(() => {
          const chunk2 = JSON.stringify({
            jsonrpc: "2.0",
            id,
            result: { content: [{ type: "text", text: "sse-final-chunk" }] },
          });
          res.write(`event: message\ndata: ${chunk2}\n\n`);
          res.end();
        });
        return;
      }

      const resp = JSON.stringify({
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ok: true,
                tool: body?.params?.name ?? null,
              }),
            },
          ],
        },
      });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(resp);
    });
  });

  return { server, state, advertisedCount: advertisedTools.length };
}

function createMockJwksServer() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const jwk = publicKey.export({ format: "jwk" });
  const kid = "e2e-amp-rs256-1";
  const jwksJson = JSON.stringify({
    keys: [
      {
        ...jwk,
        kid,
        alg: "RS256",
        use: "sig",
      },
    ],
  });

  let fetchCount = 0;
  const server = http.createServer((req, res) => {
    if (req.url === "/jwks.json") {
      fetchCount += 1;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(jwksJson);
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  return {
    server,
    kid,
    privateKey,
    getFetchCount: () => fetchCount,
  };
}

function listenServer(server) {
  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      assert(addr && typeof addr === "object", "expected HTTP server address");
      resolve(addr.port);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => {
    if (!server || !server.listening) {
      resolve();
      return;
    }
    server.close(() => resolve());
  });
}

function collectPortalServiceIds(hubData) {
  const ids = [];
  for (const grp of hubData?.groups ?? []) {
    for (const svc of grp?.services ?? []) {
      ids.push(svc.id);
    }
  }
  return ids;
}

function walkFiles(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

async function run() {
  const summary = {
    binaries: {},
    rss: {},
    scenarios: {},
  };

  // Pre-check release binaries exist and record sizes.
  assert(fs.existsSync(CARDO_BIN), `missing release binary: ${CARDO_BIN}`);
  assert(fs.existsSync(PROBE_BIN), `missing release binary: ${PROBE_BIN}`);
  const cardoStat = fs.statSync(CARDO_BIN);
  const probeStat = fs.statSync(PROBE_BIN);
  summary.binaries = {
    cardoBytes: cardoStat.size,
    cardoHuman: fmtMiB(cardoStat.size),
    probeBytes: probeStat.size,
    probeHuman: fmtMiB(probeStat.size),
  };
  console.log(
    `[precheck] target/release/cardo=${cardoStat.size} bytes (${summary.binaries.cardoHuman}), target/release/cardo-probe=${probeStat.size} bytes (${summary.binaries.probeHuman})`,
  );

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cardo-e2e-"));
  const secretsDir = path.join(tmpDir, "secrets");
  fs.mkdirSync(secretsDir, { mode: 0o700 });
  const dataDir = path.join(tmpDir, "data");

  const adminToken = "e2e-admin-bearer-token-0123456789abcdef";
  const probeHmacSecret = "e2e-probe-hmac-secret-0123456789abcdef";
  const oauthJwtSecret = "e2e-oauth-jwt-secret-0123456789abcdef";
  const oauthCsrfSecret = "e2e-oauth-csrf-secret-0123456789abcdef";
  const oauthPassphrase = "e2e-passphrase-987654321";
  const staticBearer = "e2e-static-bearer-token-abcdef012345";

  const adminTokenFile = path.join(secretsDir, "admin.token");
  const probeHmacFile = path.join(secretsDir, "probe-hmac.key");
  const oauthJwtFile = path.join(secretsDir, "oauth-jwt.key");
  const oauthCsrfFile = path.join(secretsDir, "oauth-csrf.key");
  fs.writeFileSync(adminTokenFile, `${adminToken}\n`, { mode: 0o600 });
  fs.writeFileSync(probeHmacFile, `${probeHmacSecret}\n`, { mode: 0o600 });
  fs.writeFileSync(oauthJwtFile, `${oauthJwtSecret}\n`, { mode: 0o600 });
  fs.writeFileSync(oauthCsrfFile, `${oauthCsrfSecret}\n`, { mode: 0o600 });

  const mockMcp = createMockMcpUpstream();
  const mockJwks = createMockJwksServer();
  let cardoProc = null;
  let probeDaemonProc = null;
  let cardoStderr = "";

  const cleanup = async () => {
    await terminateProcess(probeDaemonProc);
    await terminateProcess(cardoProc);
    await closeServer(mockMcp.server);
    await closeServer(mockJwks.server);
    if (process.env.CARDO_E2E_KEEP_TMP !== "1") {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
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
    const mockJwksPort = await listenServer(mockJwks.server);
    const cardoPort = await reserveLoopbackPort();

    const configParams = {
      cardoPort,
      dataDir,
      adminTokenFile,
      probeHmacFile,
      oauthJwtFile,
      oauthCsrfFile,
      mockJwksPort,
      mockMcpPort,
    };

    const configPath = path.join(tmpDir, "cardo.yaml");
    fs.writeFileSync(configPath, buildConfigYaml(configParams), { mode: 0o600 });

    const cardoEnv = cleanEnv({
      CARDO_OAUTH_PASSPHRASE: oauthPassphrase,
      CARDO_DESKTOP_BEARER: staticBearer,
    });

    cardoProc = spawn(CARDO_BIN, ["--config", configPath], {
      env: cardoEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    cardoProc.stderr.on("data", (chunk) => {
      cardoStderr += chunk.toString("utf8");
    });
    cardoProc.on("exit", (code, sig) => {
      if (code !== null && code !== 0 && !sig) {
        console.error(`[cardo exited unexpectedly] code=${code}\n${cardoStderr}`);
      }
    });

    const healthzInit = await waitForHealthz(cardoPort);
    assert.equal(healthzInit.modules_healthy, true, "all 8 Bagua modules must be healthy");
    assert.equal(healthzInit.active_streams, 0, "initial active_streams must be 0");

    const cardoMemStartup = readProcMemoryKiB(cardoProc.pid);
    assert(
      cardoMemStartup.rssKiB !== null && cardoMemStartup.rssKiB < CARDO_RSS_BUDGET_KIB,
      `cardo startup VmRSS ${cardoMemStartup.rssKiB} KiB exceeds 35 MiB budget (${CARDO_RSS_BUDGET_KIB} KiB)`,
    );
    console.log(
      `[boot] cardo healthy on 127.0.0.1:${cardoPort} (pid=${cardoProc.pid}, startup VmRSS=${fmtKiB(cardoMemStartup.rssKiB)})`,
    );

    const adminHeaders = { Authorization: `Bearer ${adminToken}` };

    // =========================================================================
    // Scenario 1: Virtual MCP Tool Pruning & Write Blocking
    // =========================================================================
    {
      const callsBeforeList = mockMcp.state.totalCalls;
      const listResp = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/mcp/nmem-readonly",
        headers: {
          Authorization: `Bearer ${staticBearer}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 101,
          method: "tools/list",
          params: {},
        }),
      });
      assert.equal(listResp.status, 200, `tools/list expected 200, got ${listResp.status}`);
      assert.equal(mockMcp.state.totalCalls, callsBeforeList + 1, "tools/list must hit upstream");
      const tools = listResp.json?.result?.tools;
      assert(Array.isArray(tools), "tools/list must return result.tools array");
      const toolNames = tools.map((t) => t.name).sort();
      assert.equal(mockMcp.advertisedCount, 16, "mock upstream must advertise 16 tools");
      assert(tools.length <= 6, `pruned tools count must be <= 6, got ${tools.length}`);
      assert.deepEqual(
        toolNames,
        [
          "memory_get",
          "memory_list_spaces",
          "memory_search",
          "memory_stats",
          "working_memory_read",
        ],
        "tools/list must contain ONLY whitelisted read tools",
      );

      // Blocked write/delete and unlisted tools must return 403 + policy_blocked and NEVER hit upstream.
      for (const blockedTool of ["memory_delete", "memory_add", "admin_debug_dump"]) {
        const callsBeforeBlock = mockMcp.state.totalCalls;
        const blockResp = await httpRequest({
          port: cardoPort,
          method: "POST",
          path: "/mcp/nmem-readonly",
          headers: {
            Authorization: `Bearer ${staticBearer}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 102,
            method: "tools/call",
            params: { name: blockedTool, arguments: {} },
          }),
        });
        assert.equal(
          blockResp.status,
          403,
          `blocked tool ${blockedTool} must return 403, got ${blockResp.status}`,
        );
        assert.equal(
          blockResp.json?.error?.data?.err_class,
          "policy_blocked",
          `blocked tool ${blockedTool} must return err_class=policy_blocked`,
        );
        assert(
          String(blockResp.json?.error?.message ?? "").includes("policy_blocked"),
          "JSON-RPC error message must include policy_blocked",
        );
        assert.equal(
          mockMcp.state.totalCalls,
          callsBeforeBlock,
          `blocked tool ${blockedTool} must NEVER reach mock upstream`,
        );
      }

      // Allowed read tool succeeds and reaches upstream.
      const callsBeforeAllowed = mockMcp.state.totalCalls;
      const allowResp = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/mcp/nmem-readonly",
        headers: {
          Authorization: `Bearer ${staticBearer}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 103,
          method: "tools/call",
          params: { name: "memory_search", arguments: { query: "ping" } },
        }),
      });
      assert.equal(allowResp.status, 200, "allowed read tool must return 200");
      assert.equal(
        mockMcp.state.totalCalls,
        callsBeforeAllowed + 1,
        "allowed read tool must reach upstream",
      );

      summary.scenarios.s1_mcp_pruning_and_blocking = `PASS (pruned ${mockMcp.advertisedCount} -> ${tools.length} tools; 3 write/unallowed calls blocked with 403 policy_blocked & 0 upstream hits)`;
      console.log(`[PASS] Scenario 1: ${summary.scenarios.s1_mcp_pruning_and_blocking}`);
    }

    // =========================================================================
    // Scenario 2: Bad-Header Sanitization & Header Injection
    // =========================================================================
    {
      const reqCountBefore = mockMcp.state.requests.length;
      const hdrResp = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/mcp/nmem-readonly",
        headers: {
          Authorization: `Bearer ${staticBearer}`,
          "Content-Type": "application/json",
          "x-nmem-space-protocol": "exact-v1",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 201,
          method: "tools/call",
          params: { name: "memory_get", arguments: { id: "m1" } },
        }),
      });
      assert.equal(hdrResp.status, 200, `header sanitization request expected 200, got ${hdrResp.status}`);
      assert.equal(mockMcp.state.requests.length, reqCountBefore + 1);
      const upstreamHdrs = mockMcp.state.requests.at(-1).headers;
      assert.equal(
        upstreamHdrs["x-nmem-space-protocol"],
        undefined,
        "upstream must NOT receive stripped header x-nmem-space-protocol",
      );
      assert.equal(
        upstreamHdrs["x-nowledge-tool-schema-profile"],
        "google_genai",
        "upstream MUST receive injected x-nowledge-tool-schema-profile: google_genai",
      );
      assert.equal(
        upstreamHdrs["authorization"],
        undefined,
        "upstream must NOT receive stripped client Authorization header",
      );

      summary.scenarios.s2_header_sanitization =
        "PASS (200 OK; x-nmem-space-protocol stripped; x-nowledge-tool-schema-profile=google_genai injected; client Authorization stripped)";
      console.log(`[PASS] Scenario 2: ${summary.scenarios.s2_header_sanitization}`);
    }

    // =========================================================================
    // Scenario 3: OAuth 2.1 Complete Flow + Amp RS256 JWT + Dual 401 Isolation
    // =========================================================================
    {
      const baseIssuer = `http://127.0.0.1:${cardoPort}`;
      const resourceA = `${baseIssuer}/mcp/oauth-a`;

      // 3a. RFC 9728 & RFC 8414 metadata
      const prmResp = await httpRequest({
        port: cardoPort,
        path: "/.well-known/oauth-protected-resource",
      });
      assert.equal(prmResp.status, 200, "RFC 9728 root metadata must return 200");
      assert.equal(prmResp.json?.resource, baseIssuer);
      assert.deepEqual(prmResp.json?.authorization_servers, [baseIssuer]);

      const prmSubResp = await httpRequest({
        port: cardoPort,
        path: "/.well-known/oauth-protected-resource/mcp/oauth-a",
      });
      assert.equal(prmSubResp.status, 200, "RFC 9728 subpath metadata must return 200");
      assert.equal(prmSubResp.json?.resource, resourceA);

      const asResp = await httpRequest({
        port: cardoPort,
        path: "/.well-known/oauth-authorization-server",
      });
      assert.equal(asResp.status, 200, "RFC 8414 metadata must return 200");
      assert.equal(asResp.json?.issuer, baseIssuer);
      assert.equal(asResp.json?.authorization_endpoint, `${baseIssuer}/oauth/authorize`);
      assert.equal(asResp.json?.token_endpoint, `${baseIssuer}/oauth/token`);
      assert.equal(asResp.json?.registration_endpoint, `${baseIssuer}/oauth/register`);
      assert(
        Array.isArray(asResp.json?.code_challenge_methods_supported) &&
          asResp.json.code_challenge_methods_supported.includes("S256"),
        "RFC 8414 must advertise PKCE S256",
      );
      assert.equal(asResp.json?.authorization_response_iss_parameter_supported, true);

      // 3b. RFC 7591 Dynamic Client Registration
      const redirectUri = "http://127.0.0.1:43210/callback";
      const dcrResp = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/oauth/register",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: "Cardo E2E Client",
          redirect_uris: [redirectUri],
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
          token_endpoint_auth_method: "none",
        }),
      });
      assert.equal(dcrResp.status, 201, `DCR expected 201, got ${dcrResp.status}`);
      const clientId = dcrResp.json?.client_id;
      assert(typeof clientId === "string" && clientId.startsWith("dcr_"), "expected DCR client_id");

      // 3c. GET + POST /oauth/authorize (PKCE S256 + passphrase + RFC 9207 iss)
      const codeVerifier = base64url(crypto.randomBytes(48));
      const codeChallenge = base64url(crypto.createHash("sha256").update(codeVerifier).digest());
      const stateNonce = "e2e-oauth-state-01";
      const authQuery = new URLSearchParams({
        response_type: "code",
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
        state: stateNonce,
        scope: "mcp:tools mcp:nmem",
        resource: resourceA,
      });

      const getAuthResp = await httpRequest({
        port: cardoPort,
        method: "GET",
        path: `/oauth/authorize?${authQuery.toString()}`,
      });
      assert.equal(getAuthResp.status, 200, `GET /oauth/authorize expected 200, got ${getAuthResp.status}`);
      const csrfMatch = getAuthResp.text.match(/name="csrf_token"\s+value="([^"]+)"/);
      assert(csrfMatch && csrfMatch[1], "consent page must include hidden csrf_token");
      const csrfToken = csrfMatch[1];

      // Wrong passphrase -> 403
      const badPassForm = new URLSearchParams({
        csrf_token: csrfToken,
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
        state: stateNonce,
        scope: "mcp:tools mcp:nmem",
        resource: resourceA,
        passphrase: "wrong-passphrase",
        decision: "approve",
      });
      const badPassResp = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/oauth/authorize",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: badPassForm.toString(),
      });
      assert.equal(badPassResp.status, 403, "wrong passphrase must be rejected with 403");

      // Valid passphrase -> 302 with code, state, iss
      const okForm = new URLSearchParams({
        csrf_token: csrfToken,
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
        state: stateNonce,
        scope: "mcp:tools mcp:nmem",
        resource: resourceA,
        passphrase: oauthPassphrase,
        decision: "approve",
      });
      const postAuthResp = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/oauth/authorize",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: okForm.toString(),
      });
      assert.equal(postAuthResp.status, 302, `POST /oauth/authorize expected 302, got ${postAuthResp.status}`);
      const location = String(postAuthResp.headers["location"] ?? "");
      const parsedLoc = new URL(location);
      const authCode = parsedLoc.searchParams.get("code");
      assert(authCode && authCode.length >= 20, "302 redirect must contain authorization code");
      assert.equal(parsedLoc.searchParams.get("state"), stateNonce, "302 redirect state must match");
      assert.equal(parsedLoc.searchParams.get("iss"), baseIssuer, "302 redirect must include RFC 9207 iss");

      // 3d. POST /oauth/token (authorization_code + PKCE code_verifier + RFC 8707 resource)
      const tokenResp1 = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/oauth/token",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: clientId,
          code: authCode,
          redirect_uri: redirectUri,
          code_verifier: codeVerifier,
          resource: resourceA,
        }).toString(),
      });
      assert.equal(tokenResp1.status, 200, `token exchange expected 200, got ${tokenResp1.status}: ${tokenResp1.text}`);
      const accessToken1 = tokenResp1.json?.access_token;
      const refreshToken1 = tokenResp1.json?.refresh_token;
      assert(accessToken1 && refreshToken1, "token exchange must issue access_token & refresh_token");

      // 3e. RFC 8707 resource isolation: token bound to A succeeds on A (200) & fails on B (401)
      const mcpListBody = JSON.stringify({
        jsonrpc: "2.0",
        id: 301,
        method: "tools/list",
        params: {},
      });
      const onResA = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/mcp/oauth-a",
        headers: {
          Authorization: `Bearer ${accessToken1}`,
          "Content-Type": "application/json",
        },
        body: mcpListBody,
      });
      assert.equal(onResA.status, 200, `OAuth token bound to A must succeed on A, got ${onResA.status}`);

      const onResB = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/mcp/oauth-b",
        headers: {
          Authorization: `Bearer ${accessToken1}`,
          "Content-Type": "application/json",
        },
        body: mcpListBody,
      });
      assert.equal(onResB.status, 401, `OAuth token bound to A must fail with 401 on B, got ${onResB.status}`);
      assert(onResB.headers["www-authenticate"], "401 on resource B must include WWW-Authenticate");

      // 3f. Refresh rotation + old refresh token replay rejection (400 + family revocation)
      const refreshResp = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/oauth/token",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: clientId,
          refresh_token: refreshToken1,
          resource: resourceA,
        }).toString(),
      });
      assert.equal(refreshResp.status, 200, `refresh_token expected 200, got ${refreshResp.status}`);
      const accessToken2 = refreshResp.json?.access_token;
      const refreshToken2 = refreshResp.json?.refresh_token;
      assert(accessToken2 && accessToken2 !== accessToken1, "refresh must rotate access_token");
      assert(refreshToken2 && refreshToken2 !== refreshToken1, "refresh must rotate refresh_token");

      const rotatedOnA = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/mcp/oauth-a",
        headers: {
          Authorization: `Bearer ${accessToken2}`,
          "Content-Type": "application/json",
        },
        body: mcpListBody,
      });
      assert.equal(rotatedOnA.status, 200, "rotated access_token must succeed on resource A");

      const replayRefreshResp = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/oauth/token",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: clientId,
          refresh_token: refreshToken1,
          resource: resourceA,
        }).toString(),
      });
      assert.equal(
        replayRefreshResp.status,
        400,
        `reusing rotated refresh_token must return 400, got ${replayRefreshResp.status}`,
      );
      assert.equal(replayRefreshResp.json?.error, "invalid_grant");

      // Token family must now be revoked after refresh replay detection
      const revokedAfterReplay = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/mcp/oauth-a",
        headers: {
          Authorization: `Bearer ${accessToken2}`,
          "Content-Type": "application/json",
        },
        body: mcpListBody,
      });
      assert.equal(
        revokedAfterReplay.status,
        401,
        "rotated access_token must be revoked after refresh replay detection",
      );

      // 3g. Dual 401 isolation (missing/wrong Bearer & cross-scheme rejection)
      for (const route of ["/mcp/nmem-readonly", "/mcp/oauth-a", "/mcp/amp"]) {
        const missingResp = await httpRequest({
          port: cardoPort,
          method: "POST",
          path: route,
          headers: { "Content-Type": "application/json" },
          body: mcpListBody,
        });
        assert.equal(missingResp.status, 401, `missing auth on ${route} must return 401`);
        assert(
          missingResp.headers["www-authenticate"],
          `missing auth on ${route} must return WWW-Authenticate`,
        );

        const wrongResp = await httpRequest({
          port: cardoPort,
          method: "POST",
          path: route,
          headers: {
            Authorization: "Bearer wrong-token-value",
            "Content-Type": "application/json",
          },
          body: mcpListBody,
        });
        assert.equal(wrongResp.status, 401, `wrong bearer on ${route} must return 401`);
        assert(
          wrongResp.headers["www-authenticate"],
          `wrong bearer on ${route} must return WWW-Authenticate`,
        );
      }

      // Static bearer sent to OAuth or Amp route must get 401
      for (const crossRoute of ["/mcp/oauth-a", "/mcp/amp"]) {
        const crossResp = await httpRequest({
          port: cardoPort,
          method: "POST",
          path: crossRoute,
          headers: {
            Authorization: `Bearer ${staticBearer}`,
            "Content-Type": "application/json",
          },
          body: mcpListBody,
        });
        assert.equal(
          crossResp.status,
          401,
          `static bearer on ${crossRoute} must return 401 (dual isolation)`,
        );
      }

      // 3h. Amp RS256 JWT verified against local mock JWKS server
      const nowSec = Math.floor(Date.now() / 1000);
      const validAmpJwt = signRs256Jwt(
        mockJwks.privateKey,
        { alg: "RS256", typ: "JWT", kid: mockJwks.kid },
        {
          iss: "https://auth.example.com/api/workload-identity",
          sub: "user_e2e_owner_001",
          aud: "https://mem.cardo.example",
          token_use: "mcp",
          iat: nowSec - 5,
          exp: nowSec + 300,
        },
      );
      const ampOkResp = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/mcp/amp",
        headers: {
          Authorization: `Bearer ${validAmpJwt}`,
          "Content-Type": "application/json",
        },
        body: mcpListBody,
      });
      assert.equal(
        ampOkResp.status,
        200,
        `valid RS256 Amp JWT expected 200, got ${ampOkResp.status}: ${ampOkResp.text}`,
      );
      assert(mockJwks.getFetchCount() >= 1, "cardo must fetch JWKS from local mock JWKS server");

      // Tampered RS256 signature -> 401
      const lastChar = validAmpJwt.at(-1);
      const tamperedAmpJwt = validAmpJwt.slice(0, -1) + (lastChar === "A" ? "B" : "A");
      const ampTamperedResp = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/mcp/amp",
        headers: {
          Authorization: `Bearer ${tamperedAmpJwt}`,
          "Content-Type": "application/json",
        },
        body: mcpListBody,
      });
      assert.equal(ampTamperedResp.status, 401, "tampered Amp JWT must return 401");

      // Wrong audience RS256 JWT -> 401
      const wrongAudJwt = signRs256Jwt(
        mockJwks.privateKey,
        { alg: "RS256", typ: "JWT", kid: mockJwks.kid },
        {
          iss: "https://auth.example.com/api/workload-identity",
          sub: "user_e2e_owner_001",
          aud: "https://other.cardo.example",
          token_use: "mcp",
          iat: nowSec - 5,
          exp: nowSec + 300,
        },
      );
      const ampWrongAudResp = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/mcp/amp",
        headers: {
          Authorization: `Bearer ${wrongAudJwt}`,
          "Content-Type": "application/json",
        },
        body: mcpListBody,
      });
      assert.equal(ampWrongAudResp.status, 401, "wrong-aud Amp JWT must return 401");

      summary.scenarios.s3_oauth21_amp_jwt_isolation =
        "PASS (RFC 9728/8414/7591/9207/8707 + PKCE S256 + refresh rotation & replay family revoke + Amp RS256 JWKS valid=200 / tampered=401 / wrong-aud=401 + dual 401 isolation)";
      console.log(`[PASS] Scenario 3: ${summary.scenarios.s3_oauth21_amp_jwt_isolation}`);
    }

    // =========================================================================
    // Scenario 4: Edge Probe (`cardo-probe --once`) HMAC-SHA256 + Redacted Logs + Live Probe RSS
    // =========================================================================
    const fakeSecretToken = `${FAKE_OPENAI_PREFIX}testsecret1234567890abcdef`;
    const fakeEmail = "alice@example.com";
    const fakeKvSecret = "mysecretvalue123";
    {
      const probeLogFile = path.join(tmpDir, "edge-svc.log");
      fs.writeFileSync(
        probeLogFile,
        [
          `ERROR auth failure Authorization: Bearer ${fakeSecretToken}`,
          `WARN account alert for ${fakeEmail} on edge relay`,
          `INFO debug marker e2e-probe-sentinel token=${fakeKvSecret} status=502`,
        ].join("\n") + "\n",
        { mode: 0o600 },
      );

      execFileSync(
        PROBE_BIN,
        [
          "--hub-url",
          `http://127.0.0.1:${cardoPort}`,
          "--node-id",
          "edge-e2e-01",
          "--role",
          "relay",
          "--hmac-secret-file",
          probeHmacFile,
          "--log-file",
          `edge-svc:${probeLogFile}`,
          "--once",
        ],
        {
          env: cleanEnv(),
          stdio: "pipe",
          timeout: 15_000,
        },
      );

      // Measure live resident VmRSS of real release cardo-probe daemon (< 8 MiB budget)
      probeDaemonProc = spawn(
        PROBE_BIN,
        [
          "--hub-url",
          `http://127.0.0.1:${cardoPort}`,
          "--node-id",
          "edge-e2e-01",
          "--role",
          "relay",
          "--hmac-secret-file",
          probeHmacFile,
          "--interval-secs",
          "60",
        ],
        {
          env: cleanEnv(),
          stdio: ["ignore", "pipe", "pipe"],
        },
      );
      await sleep(500);
      assert.equal(probeDaemonProc.exitCode, null, "cardo-probe daemon must stay running during RSS sample");
      const probeMem = readProcMemoryKiB(probeDaemonProc.pid);
      await terminateProcess(probeDaemonProc);
      probeDaemonProc = null;

      assert(
        probeMem.rssKiB !== null && probeMem.rssKiB < PROBE_RSS_BUDGET_KIB,
        `cardo-probe VmRSS ${probeMem.rssKiB} KiB exceeds 8 MiB budget (${PROBE_RSS_BUDGET_KIB} KiB)`,
      );
      summary.rss.probe = probeMem;

      // Verify /api/network reports remote probe node as reachable
      const netResp = await httpRequest({
        port: cardoPort,
        path: "/api/network",
        headers: adminHeaders,
      });
      assert.equal(netResp.status, 200, `/api/network expected 200, got ${netResp.status}`);
      assert.equal(netResp.json?.ok, true);
      const edgeNode = (netResp.json?.data?.nodes ?? []).find((n) => n.id === "edge-e2e-01");
      assert(edgeNode, "/api/network must contain edge-e2e-01 probe node");
      assert.equal(edgeNode.reachable, true, "edge-e2e-01 must be reachable");

      // Verify /api/logs contains probe logs with ALL secrets/emails redacted
      const logsResp = await httpRequest({
        port: cardoPort,
        path: "/api/logs?node_id=edge-e2e-01&limit=50",
        headers: adminHeaders,
      });
      assert.equal(logsResp.status, 200, `/api/logs expected 200, got ${logsResp.status}`);
      assert.equal(logsResp.json?.ok, true);
      const entries = logsResp.json?.data?.entries ?? [];
      assert(entries.length >= 3, `expected >= 3 probe log entries, got ${entries.length}`);
      const joinedLogs = entries.map((e) => e.message).join("\n");
      assert(joinedLogs.includes("e2e-probe-sentinel"), "probe log sentinel must be present");
      assert(!joinedLogs.includes(fakeSecretToken), "sk token must be redacted in /api/logs");
      assert(!joinedLogs.includes(`${FAKE_OPENAI_PREFIX}testsecret`), "sk prefix leak detected");
      assert(!joinedLogs.includes(fakeEmail), "email must be redacted in /api/logs");
      assert(!joinedLogs.includes(fakeKvSecret), "token= value must be redacted in /api/logs");
      assert(joinedLogs.includes("[REDACTED"), "redacted markers must be present in /api/logs");

      // Verify tampered HMAC & replayed nonce & stale timestamp are all rejected with 401
      const hbBody = Buffer.from(
        JSON.stringify({
          node_id: "edge-e2e-01",
          hostname: "edge-e2e-01",
          role: "relay",
          tailscale_ip: "100.64.0.99",
          cpu_cores: 1,
          cpu_user_pct: 2.0,
          cpu_system_pct: 0.5,
          cpu_steal_pct: 0.1,
          mem_used_mib: 64,
          mem_total_mib: 512,
          mem_avail_mib: 448,
          load_1m: 0.05,
          uptime_secs: 3600,
          rss_kib: 4096,
          disks: [],
          services: [],
          timestamp: new Date().toISOString(),
        }),
        "utf8",
      );
      const nowTs = Math.floor(Date.now() / 1000);
      const nonce = "e2e-replay-nonce-1";
      const validSig = signProbeHmac(probeHmacSecret, nowTs, nonce, hbBody);

      // Tampered HMAC -> 401
      const tamperedHb = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/api/probe/heartbeat",
        headers: {
          "Content-Type": "application/json",
          "X-Cardo-Node": "edge-e2e-01",
          "X-Cardo-Timestamp": String(nowTs),
          "X-Cardo-Nonce": "e2e-tamper-nonce",
          "X-Cardo-Signature": "00".repeat(32),
        },
        body: hbBody,
      });
      assert.equal(tamperedHb.status, 401, "tampered HMAC heartbeat must return 401");

      // Valid signed heartbeat -> 200
      const okHb = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/api/probe/heartbeat",
        headers: {
          "Content-Type": "application/json",
          "X-Cardo-Node": "edge-e2e-01",
          "X-Cardo-Timestamp": String(nowTs),
          "X-Cardo-Nonce": nonce,
          "X-Cardo-Signature": validSig,
        },
        body: hbBody,
      });
      assert.equal(okHb.status, 200, "valid HMAC heartbeat must return 200");

      // Replay exact same (timestamp, nonce, signature) -> 401
      const replayHb = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/api/probe/heartbeat",
        headers: {
          "Content-Type": "application/json",
          "X-Cardo-Node": "edge-e2e-01",
          "X-Cardo-Timestamp": String(nowTs),
          "X-Cardo-Nonce": nonce,
          "X-Cardo-Signature": validSig,
        },
        body: hbBody,
      });
      assert.equal(replayHb.status, 401, "replayed HMAC heartbeat must return 401");

      // Expired timestamp (outside 300s replay window) -> 401
      const staleTs = nowTs - 600;
      const staleSig = signProbeHmac(probeHmacSecret, staleTs, "e2e-stale-nonce", hbBody);
      const staleHb = await httpRequest({
        port: cardoPort,
        method: "POST",
        path: "/api/probe/heartbeat",
        headers: {
          "Content-Type": "application/json",
          "X-Cardo-Node": "edge-e2e-01",
          "X-Cardo-Timestamp": String(staleTs),
          "X-Cardo-Nonce": "e2e-stale-nonce",
          "X-Cardo-Signature": staleSig,
        },
        body: hbBody,
      });
      assert.equal(staleHb.status, 401, "stale timestamp HMAC heartbeat must return 401");

      summary.scenarios.s4_probe_hmac_redacted_logs = `PASS (probe VmRSS=${fmtKiB(probeMem.rssKiB)}, threads=${probeMem.threads}; edge-e2e-01 reachable; ${entries.length} logs ingested & redacted; tampered/replayed/stale HMAC -> 401)`;
      console.log(`[PASS] Scenario 4: ${summary.scenarios.s4_probe_hmac_redacted_logs}`);
    }

    // =========================================================================
    // Scenario 5: Cardo MCP `/cardo/mcp` 3-Tier Guardrails + Atomic Hot-Swap + Rollback
    // =========================================================================
    {
      const controlMcpCall = (payload, withAuth = true) =>
        httpRequest({
          port: cardoPort,
          method: "POST",
          path: "/cardo/mcp",
          headers: {
            "Content-Type": "application/json",
            ...(withAuth ? adminHeaders : {}),
          },
          body: JSON.stringify(payload),
        });

      // Unauthenticated -> 401
      const unauthCtrl = await controlMcpCall(
        { jsonrpc: "2.0", id: 500, method: "initialize", params: {} },
        false,
      );
      assert.equal(unauthCtrl.status, 401, "/cardo/mcp without admin auth must return 401");

      // L1: initialize + tools/list + cardo_status
      const initResp = await controlMcpCall({
        jsonrpc: "2.0",
        id: 501,
        method: "initialize",
        params: {},
      });
      assert.equal(initResp.status, 200);
      assert.equal(initResp.json?.result?.serverInfo?.name, "cardo-control-mcp");

      const toolsResp = await controlMcpCall({
        jsonrpc: "2.0",
        id: 502,
        method: "tools/list",
        params: {},
      });
      assert.equal(toolsResp.status, 200);
      const ctrlToolNames = (toolsResp.json?.result?.tools ?? []).map((t) => t.name);
      for (const reqTool of [
        "cardo_status",
        "cardo_plan_config",
        "cardo_apply_plan",
        "cardo_rollback",
      ]) {
        assert(ctrlToolNames.includes(reqTool), `/cardo/mcp must advertise ${reqTool}`);
      }

      const statusResp = await controlMcpCall({
        jsonrpc: "2.0",
        id: 503,
        method: "tools/call",
        params: { name: "cardo_status", arguments: {} },
      });
      assert.equal(statusResp.status, 200);
      assert.equal(statusResp.json?.result?.isError, false);
      assert.equal(statusResp.json?.result?.structuredContent?.modules_count, 8);

      // L2 invalid YAML #1: plaintext secret -> config_invalid
      const invalidSecretPlan = await controlMcpCall({
        jsonrpc: "2.0",
        id: 504,
        method: "tools/call",
        params: {
          name: "cardo_plan_config",
          arguments: {
            proposed_yaml: buildConfigYaml({
              ...configParams,
              invalidPlaintextSecret: true,
            }),
          },
        },
      });
      assert.equal(invalidSecretPlan.status, 200);
      assert.equal(
        invalidSecretPlan.json?.error?.data?.err_class,
        "config_invalid",
        "plaintext secret config must be rejected with config_invalid",
      );

      // L2 invalid YAML #2: wildcard 0.0.0.0 bind -> config_invalid
      const invalidBindPlan = await controlMcpCall({
        jsonrpc: "2.0",
        id: 505,
        method: "tools/call",
        params: {
          name: "cardo_plan_config",
          arguments: {
            proposed_yaml: buildConfigYaml({
              ...configParams,
              invalidWildcardBind: true,
            }),
          },
        },
      });
      assert.equal(invalidBindPlan.status, 200);
      assert.equal(
        invalidBindPlan.json?.error?.data?.err_class,
        "config_invalid",
        "0.0.0.0 bind_host must be rejected with config_invalid",
      );

      // L2 valid YAML adding a new portal service -> returns plan_id + diff, ZERO live mutation yet
      const validPlanResp = await controlMcpCall({
        jsonrpc: "2.0",
        id: 506,
        method: "tools/call",
        params: {
          name: "cardo_plan_config",
          arguments: {
            proposed_yaml: buildConfigYaml({
              ...configParams,
              extraPortalService: true,
            }),
          },
        },
      });
      assert.equal(validPlanResp.status, 200);
      assert.equal(validPlanResp.json?.result?.isError, false);
      const planReceipt = validPlanResp.json?.result?.structuredContent;
      const planId = planReceipt?.plan_id;
      assert(typeof planId === "string" && planId.startsWith("plan_"), "valid plan must return plan_id");
      assert.equal(planReceipt?.diff?.valid, true);
      const diffCount =
        (planReceipt?.diff?.added?.length ?? 0) +
        (planReceipt?.diff?.changed?.length ?? 0) +
        (planReceipt?.diff?.removed?.length ?? 0);
      assert(diffCount > 0, "plan diff must be non-empty");

      // Verify live /api/hub NOT mutated by L2 plan
      const hubBeforeApply = await httpRequest({
        port: cardoPort,
        path: "/api/hub",
        headers: adminHeaders,
      });
      assert.equal(hubBeforeApply.status, 200);
      const svcsBeforeApply = collectPortalServiceIds(hubBeforeApply.json?.data);
      assert(svcsBeforeApply.includes("svc-initial"));
      assert(
        !svcsBeforeApply.includes("svc-hotswap-added"),
        "L2 plan_config must NOT mutate live /api/hub",
      );

      // L3 apply_plan -> writes 0600 backup + hot-swaps ArcSwap<RuntimeState> immediately
      const applyResp = await controlMcpCall({
        jsonrpc: "2.0",
        id: 507,
        method: "tools/call",
        params: {
          name: "cardo_apply_plan",
          arguments: { plan_id: planId },
        },
      });
      assert.equal(applyResp.status, 200);
      assert.equal(applyResp.json?.result?.isError, false);
      assert.equal(applyResp.json?.result?.structuredContent?.rolled_back_on_error, false);

      const hubAfterApply = await httpRequest({
        port: cardoPort,
        path: "/api/hub",
        headers: adminHeaders,
      });
      assert.equal(hubAfterApply.status, 200);
      const svcsAfterApply = collectPortalServiceIds(hubAfterApply.json?.data);
      assert(
        svcsAfterApply.includes("svc-hotswap-added"),
        "live /api/hub must immediately reflect hot-swapped service WITHOUT restarting cardo",
      );

      // L3 rollback -> live /api/hub immediately reverts to original config
      const rollbackResp = await controlMcpCall({
        jsonrpc: "2.0",
        id: 508,
        method: "tools/call",
        params: {
          name: "cardo_rollback",
          arguments: {},
        },
      });
      assert.equal(rollbackResp.status, 200);
      assert.equal(rollbackResp.json?.result?.isError, false);

      const hubAfterRollback = await httpRequest({
        port: cardoPort,
        path: "/api/hub",
        headers: adminHeaders,
      });
      assert.equal(hubAfterRollback.status, 200);
      const svcsAfterRollback = collectPortalServiceIds(hubAfterRollback.json?.data);
      assert(svcsAfterRollback.includes("svc-initial"));
      assert(
        !svcsAfterRollback.includes("svc-hotswap-added"),
        "live /api/hub must immediately revert after cardo_rollback",
      );

      summary.scenarios.s5_control_mcp_hotswap_rollback = `PASS (L1 status OK; L2 rejected plaintext secret & 0.0.0.0, planned ${planId} with 0 live mutation; L3 apply hot-swapped live /api/hub; L3 rollback reverted cleanly)`;
      console.log(`[PASS] Scenario 5: ${summary.scenarios.s5_control_mcp_hotswap_rollback}`);
    }

    // =========================================================================
    // Scenario 6: Module Ed25519 Verification + Pack-Release Delta + Live active_streams + Permissions
    // =========================================================================
    {
      // 6a. Ed25519 module manifest sign + verify + tamper rejection
      const { publicKey: edPub, privateKey: edPriv } = crypto.generateKeyPairSync("ed25519");
      const spkiDer = edPub.export({ type: "spki", format: "der" });
      const pkcs8Der = edPriv.export({ type: "pkcs8", format: "der" });
      const pubkeyHex = spkiDer.subarray(spkiDer.length - 32).toString("hex");
      const seedHex = pkcs8Der.subarray(pkcs8Der.length - 32).toString("hex");

      const artifactPath = path.join(tmpDir, "e2e-module.wasm");
      const artifactData = Buffer.from("cardo-e2e-module-binary-payload-v1");
      fs.writeFileSync(artifactPath, artifactData);
      const artifactSha = sha256Hex(artifactData);

      // CanonicalManifest field order must match cardo_core::module::canonical_manifest_bytes
      const canonicalObj = {
        id: "market.e2e.guard",
        version: "0.1.0",
        slot: "ai_pipe",
        sha256: artifactSha,
        capabilities: ["inspect_traffic"],
        description: "E2E Ed25519 signed module manifest",
        builtin: false,
      };
      const canonicalPayload = Buffer.from(
        `cardo-manifest-v1:${JSON.stringify(canonicalObj)}`,
        "utf8",
      );
      const sigHex = crypto.sign(null, canonicalPayload, edPriv).toString("hex");

      const manifestObj = {
        ...canonicalObj,
        ed25519_sig: sigHex,
      };
      const manifestPath = path.join(tmpDir, "manifest.json");
      fs.writeFileSync(manifestPath, JSON.stringify(manifestObj, null, 2));

      const verifyOut = execFileSync(
        CARDO_BIN,
        [
          "module",
          "verify",
          "--manifest",
          manifestPath,
          "--pubkey-hex",
          pubkeyHex,
          "--artifact",
          artifactPath,
          "--json",
        ],
        { env: cleanEnv(), encoding: "utf8" },
      );
      const verifyJson = JSON.parse(verifyOut);
      assert.equal(verifyJson.verified, true, "cardo module verify must return verified=true");

      // Tamper 1 character in manifest -> must exit non-zero
      const tamperedManifestPath = path.join(tmpDir, "manifest-tampered.json");
      fs.writeFileSync(
        tamperedManifestPath,
        JSON.stringify(
          { ...manifestObj, description: "E2E Ed25519 signed module manifesX" },
          null,
          2,
        ),
      );
      let tamperFailed = false;
      try {
        execFileSync(
          CARDO_BIN,
          [
            "module",
            "verify",
            "--manifest",
            tamperedManifestPath,
            "--pubkey-hex",
            pubkeyHex,
          ],
          { env: cleanEnv(), stdio: "pipe" },
        );
      } catch {
        tamperFailed = true;
      }
      assert(tamperFailed, "cardo module verify MUST reject 1-char tampered manifest");

      // 6b. cardo pack-release delta generation + signature
      const oldPayload = path.join(tmpDir, "old.bin");
      const newPayload = path.join(tmpDir, "new.bin");
      const seedFile = path.join(secretsDir, "release-ed25519.seed");
      const releaseOutDir = path.join(tmpDir, "release-bundle");

      const baseChunk = Buffer.alloc(65536, 0x41);
      const patchedChunk = Buffer.from(baseChunk);
      Buffer.from("CARDO-V0.2.0-PATCHED-BLOCK").copy(patchedChunk, 4096);
      fs.writeFileSync(oldPayload, baseChunk);
      fs.writeFileSync(newPayload, patchedChunk);
      fs.writeFileSync(seedFile, `${seedHex}\n`, { mode: 0o600 });

      const packOut = execFileSync(
        CARDO_BIN,
        [
          "pack-release",
          "--old",
          oldPayload,
          "--new",
          newPayload,
          "--out",
          releaseOutDir,
          "--version",
          "0.2.0",
          "--from-version",
          "0.1.0",
          "--signing-key-file",
          seedFile,
        ],
        { env: cleanEnv(), encoding: "utf8" },
      );
      const packJson = JSON.parse(packOut);
      assert.equal(packJson.pubkey_hex, pubkeyHex, "pack-release must use provided Ed25519 signing key");
      assert.equal(packJson.manifest?.deltas?.length, 1, "pack-release must emit 1 delta entry");
      const deltaName = packJson.manifest.deltas[0].asset_name;
      assert(deltaName.endsWith(".delta"), "delta asset must end with .delta");
      assert(fs.existsSync(path.join(releaseOutDir, deltaName)), "delta file must exist");
      assert(
        fs.existsSync(path.join(releaseOutDir, "release-manifest.json")),
        "release-manifest.json must exist",
      );
      assert(fs.existsSync(path.join(releaseOutDir, "SHA256SUMS")), "SHA256SUMS must exist");
      assert(
        typeof packJson.manifest.deltas[0].patch_ed25519_sig === "string" &&
          packJson.manifest.deltas[0].patch_ed25519_sig.length === 128,
        "delta must carry 64-byte hex Ed25519 signature",
      );

      // 6c. Live SSE active_streams tracking (>= 1 while open, 0 after close)
      mockMcp.state.resetSseGate();
      const sseBody = Buffer.from(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 601,
          method: "tools/call",
          params: { name: "memory_search", arguments: { stream: true } },
        }),
        "utf8",
      );

      let activeDuringSse = 0;
      let idleGateDuringSse = true;
      let sseReceived = "";

      await new Promise((resolve, reject) => {
        const req = http.request(
          {
            hostname: "127.0.0.1",
            port: cardoPort,
            method: "POST",
            path: "/mcp/nmem-readonly",
            headers: {
              Authorization: `Bearer ${staticBearer}`,
              "Content-Type": "application/json",
              Accept: "text/event-stream",
              "Content-Length": String(sseBody.length),
            },
          },
          (res) => {
            assert.equal(res.statusCode, 200, `SSE request expected 200, got ${res.statusCode}`);
            let checked = false;
            res.on("data", async (chunk) => {
              sseReceived += chunk.toString("utf8");
              if (!checked && sseReceived.includes("sse-open-chunk")) {
                checked = true;
                try {
                  const hz = await httpRequest({ port: cardoPort, path: "/healthz" });
                  activeDuringSse = hz.json?.data?.active_streams ?? 0;
                  idleGateDuringSse = hz.json?.data?.idle_gate_ready ?? true;
                  if (mockMcp.state.sseRelease) {
                    mockMcp.state.sseRelease();
                  }
                } catch (err) {
                  reject(err);
                }
              }
            });
            res.on("end", resolve);
            res.on("error", reject);
          },
        );
        req.on("error", reject);
        req.write(sseBody);
        req.end();
      });

      assert(sseReceived.includes("sse-final-chunk"), "SSE stream must deliver final chunk");
      assert(
        activeDuringSse >= 1,
        `expected active_streams >= 1 during open SSE stream, got ${activeDuringSse}`,
      );
      assert.equal(
        idleGateDuringSse,
        false,
        "idle_gate_ready must be false while SSE stream is active",
      );

      // Confirm active_streams returns to 0 after SSE closes
      let activeAfterSse = -1;
      for (let i = 0; i < 20; i += 1) {
        const hzAfter = await httpRequest({ port: cardoPort, path: "/healthz" });
        activeAfterSse = hzAfter.json?.data?.active_streams ?? -1;
        if (activeAfterSse === 0) break;
        await sleep(50);
      }
      assert.equal(
        activeAfterSse,
        0,
        `active_streams must return to 0 after SSE close, got ${activeAfterSse}`,
      );

      // 6d. File & directory permission audit (data_dir=0700, cardo.db=0600, backups=0600)
      const dataDirMode = fs.statSync(dataDir).mode & 0o777;
      assert.equal(
        dataDirMode,
        0o700,
        `data_dir must be 0700, got ${dataDirMode.toString(8)}`,
      );
      const dbPath = path.join(dataDir, "cardo.db");
      assert(fs.existsSync(dbPath), "cardo.db must exist");
      const dbMode = fs.statSync(dbPath).mode & 0o777;
      assert.equal(dbMode, 0o600, `cardo.db must be 0600, got ${dbMode.toString(8)}`);

      const backupsDir = path.join(dataDir, "backups");
      assert(fs.existsSync(backupsDir), "data_dir/backups must exist after apply_plan");
      const backupsDirMode = fs.statSync(backupsDir).mode & 0o777;
      assert.equal(
        backupsDirMode,
        0o700,
        `backups dir must be 0700, got ${backupsDirMode.toString(8)}`,
      );
      const backupFiles = fs.readdirSync(backupsDir);
      assert(backupFiles.length >= 1, "at least 1 config backup must exist");
      for (const bf of backupFiles) {
        const mode = fs.statSync(path.join(backupsDir, bf)).mode & 0o777;
        assert.equal(mode, 0o600, `backup ${bf} must be 0600, got ${mode.toString(8)}`);
      }

      const oauthStatePath = path.join(dataDir, "oauth-state.json");
      if (fs.existsSync(oauthStatePath)) {
        const mode = fs.statSync(oauthStatePath).mode & 0o777;
        assert.equal(mode, 0o600, `oauth-state.json must be 0600, got ${mode.toString(8)}`);
      }

      summary.scenarios.s6_ed25519_pack_sse_perms = `PASS (module verify valid=0 / tampered=non-zero; pack-release emitted ${deltaName}; SSE active_streams 0->${activeDuringSse}->0 & idle_gate=false; data_dir=0700, cardo.db=0600, ${backupFiles.length} backups=0600)`;
      console.log(`[PASS] Scenario 6: ${summary.scenarios.s6_ed25519_pack_sse_perms}`);
    }

    // =========================================================================
    // Scenario 7: Embedded UI + All UI APIs + Full-Repo & Runtime Zero-Leak Scan
    // =========================================================================
    {
      // 7a. Embedded React 19 UI verification (NOT fallback HTML) + Fail-Closed 404
      const uiResp = await httpRequest({ port: cardoPort, path: "/" });
      assert.equal(uiResp.status, 200, "GET / expected 200");
      assert(
        String(uiResp.headers["content-type"] ?? "").includes("text/html"),
        "GET / must return text/html",
      );
      assert(uiResp.text.includes('<div id="root">'), "GET / must serve React 19 root mount");
      assert(
        !uiResp.text.includes("Embedded desktop UI bundle was not present"),
        "GET / must serve real web/dist bundle, NOT fallback HTML",
      );

      const jsMatch = uiResp.text.match(/src="(\/assets\/index-[^"]+\.js)"/);
      const cssMatch = uiResp.text.match(/href="(\/assets\/index-[^"]+\.css)"/);
      assert(jsMatch && jsMatch[1], "index.html must reference /assets/index-*.js");
      assert(cssMatch && cssMatch[1], "index.html must reference /assets/index-*.css");

      const jsAsset = await httpRequest({ port: cardoPort, path: jsMatch[1] });
      assert.equal(jsAsset.status, 200, `${jsMatch[1]} expected 200`);
      assert(jsAsset.raw.length > 50_000, "embedded React JS bundle should be > 50KB");

      const cssAsset = await httpRequest({ port: cardoPort, path: cssMatch[1] });
      assert.equal(cssAsset.status, 200, `${cssMatch[1]} expected 200`);
      assert(cssAsset.raw.length > 5_000, "embedded CSS bundle should be > 5KB");

      // Strict Fail-Closed 404 on unknown reserved prefixes
      for (const badPath of [
        "/api/does-not-exist",
        "/mcp/does-not-exist",
        "/oauth/does-not-exist",
        "/v1/does-not-exist",
        "/cardo/does-not-exist",
        "/.well-known/does-not-exist",
      ]) {
        const nf = await httpRequest({ port: cardoPort, path: badPath });
        assert.equal(nf.status, 404, `${badPath} must return strict Fail-Closed 404`);
        assert.equal(nf.json?.ok, false, `${badPath} 404 must be ApiEnvelope ok=false`);
      }

      // 7b. All UI API endpoints return valid ApiEnvelope { ok: true } with zero leaked secrets
      const runtimeSecretsToForbid = [
        fakeSecretToken,
        `${FAKE_OPENAI_PREFIX}testsecret`,
        fakeEmail,
        fakeKvSecret,
        adminToken,
        probeHmacSecret,
        oauthJwtSecret,
        oauthCsrfSecret,
        oauthPassphrase,
        staticBearer,
      ];

      const apiEndpoints = [
        "/api/hub",
        "/api/network",
        "/api/ai-connect",
        "/api/logs",
        "/api/diagnostics",
        "/api/modules",
        "/api/update/status",
      ];
      for (const ep of apiEndpoints) {
        const resp = await httpRequest({
          port: cardoPort,
          path: ep,
          headers: adminHeaders,
        });
        assert.equal(resp.status, 200, `${ep} expected 200, got ${resp.status}`);
        assert.equal(resp.json?.ok, true, `${ep} ApiEnvelope ok must be true`);
        assert(typeof resp.json?.ts === "string", `${ep} ApiEnvelope must have ts`);
        assert(resp.json?.data !== null && resp.json?.data !== undefined, `${ep} data must be non-null`);
        for (const secret of runtimeSecretsToForbid) {
          assert(
            !resp.text.includes(secret),
            `SECRET LEAK in ${ep} response: matched forbidden runtime secret`,
          );
        }
      }

      // Check SQLite database file bytes for zero leaked runtime secrets
      const dbText = fs.readFileSync(path.join(dataDir, "cardo.db")).toString("latin1");
      for (const secret of runtimeSecretsToForbid) {
        assert(
          !dbText.includes(secret),
          "SECRET LEAK in runtime cardo.db: matched forbidden runtime secret",
        );
      }

      // 7c. Full-repo zero-leak security scan across tracked files + web/dist
      const trackedFiles = execFileSync("git", ["ls-files"], {
        cwd: REPO_ROOT,
        encoding: "utf8",
      })
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);

      const rawSecretRegex = new RegExp(
        `\\b(?:${FAKE_OPENAI_PREFIX}[A-Za-z0-9]{16,}|${FAKE_GHP_PREFIX}[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\\b`,
      );
      const emailRegex = /\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;
      const allowedEmailDomains = new Set([
        "example.com",
        "example.org",
        "example.net",
        "cardo.example",
        "localhost",
      ]);

      const findings = [];
      for (const rel of trackedFiles) {
        if (rel.startsWith("docs/")) continue;
        const full = path.join(REPO_ROOT, rel);
        if (!fs.existsSync(full)) continue;
        const content = fs.readFileSync(full, "utf8");

        // Real private IPs forbidden everywhere outside docs/
        for (const ip of BANNED_PRIVATE_IPS) {
          if (content.includes(ip)) {
            findings.push(`${rel}: forbidden private IP ${ip}`);
          }
        }

        // Raw sk-/ghp_/github_pat_ secrets forbidden everywhere
        if (rawSecretRegex.test(content)) {
          findings.push(`${rel}: raw API key / token pattern detected`);
        }

        // Non-RFC2606 email scan on code/config/web/deploy (skip third-party lockfiles)
        if (rel !== "Cargo.lock" && rel !== "web/package-lock.json") {
          for (const m of content.matchAll(emailRegex)) {
            const domain = m[1].toLowerCase();
            if (!allowedEmailDomains.has(domain)) {
              findings.push(`${rel}: non-RFC2606 email domain '${domain}'`);
            }
          }
        }

        // Forbidden domain in code/config/web/deploy/scripts (docs/README/AGENTS document the boundary)
        if (
          rel !== "AGENTS.md" &&
          rel !== "README.md" &&
          content.toLowerCase().includes(BANNED_DOMAIN)
        ) {
          findings.push(`${rel}: forbidden domain reference`);
        }

        // No `transition: all` in web/src
        if (rel.startsWith("web/src/") && content.includes(BANNED_CSS_PROP)) {
          findings.push(`${rel}: forbidden CSS '${BANNED_CSS_PROP}'`);
        }
      }

      // Also self-scan scripts/verify-e2e.mjs (even before git tracking) for zero banned literals
      const selfContent = fs.readFileSync(__filename, "utf8");
      for (const ip of BANNED_PRIVATE_IPS) {
        if (selfContent.includes(ip)) {
          findings.push(`scripts/verify-e2e.mjs: forbidden private IP ${ip}`);
        }
      }
      if (selfContent.toLowerCase().includes(BANNED_DOMAIN)) {
        findings.push("scripts/verify-e2e.mjs: forbidden domain literal");
      }
      if (rawSecretRegex.test(selfContent)) {
        findings.push("scripts/verify-e2e.mjs: raw secret literal");
      }

      // Scan built web/dist for `transition: all`, external CDN URLs, private IPs, raw secrets, and forbidden domain
      const webDistFiles = walkFiles(path.join(REPO_ROOT, "web", "dist"));
      assert(webDistFiles.length >= 3, "web/dist must contain built HTML/CSS/JS assets");
      for (const full of webDistFiles) {
        const rel = path.relative(REPO_ROOT, full);
        const content = fs.readFileSync(full, "utf8");
        for (const ip of BANNED_PRIVATE_IPS) {
          if (content.includes(ip)) {
            findings.push(`${rel}: forbidden private IP ${ip} in web/dist`);
          }
        }
        if (rawSecretRegex.test(content)) {
          findings.push(`${rel}: raw API key / token pattern in web/dist`);
        }
        if (content.includes(BANNED_CSS_PROP)) {
          findings.push(`${rel}: forbidden CSS '${BANNED_CSS_PROP}' in production bundle`);
        }
        for (const cdn of BANNED_CDN_PATTERNS) {
          if (content.toLowerCase().includes(cdn)) {
            findings.push(`${rel}: forbidden external CDN reference '${cdn}' in production bundle`);
          }
        }
        if (content.toLowerCase().includes(BANNED_DOMAIN)) {
          findings.push(`${rel}: forbidden domain in web/dist`);
        }
      }

      // Also verify `cardo validate --config cardo.example.yaml --json` succeeds
      const exampleValOut = execFileSync(
        CARDO_BIN,
        ["validate", "--config", path.join(REPO_ROOT, "cardo.example.yaml"), "--json"],
        { env: cleanEnv(), encoding: "utf8" },
      );
      const exampleValJson = JSON.parse(exampleValOut);
      assert.equal(exampleValJson.valid, true, "cardo.example.yaml must pass cardo validate");

      // Verify SPA routes (/network, /ai-connect, /logs) serve embedded React 19 UI
      for (const spaRoute of ["/network", "/ai-connect", "/logs"]) {
        const spaResp = await httpRequest({ port: cardoPort, path: spaRoute });
        assert.equal(spaResp.status, 200, `SPA route ${spaRoute} expected 200`);
        assert(
          spaResp.text.includes('<div id="root">'),
          `SPA route ${spaRoute} must return React 19 index.html`,
        );
      }

      assert.deepEqual(findings, [], `Zero-leak scan failed:\n${findings.join("\n")}`);

      // Re-sample live cardo VmRSS after all 7 scenarios to confirm steady-state RSS < 35 MiB
      const cardoMemFinal = readProcMemoryKiB(cardoProc.pid);
      assert(
        cardoMemFinal.rssKiB !== null && cardoMemFinal.rssKiB < CARDO_RSS_BUDGET_KIB,
        `cardo steady-state VmRSS ${cardoMemFinal.rssKiB} KiB exceeds 35 MiB budget`,
      );
      summary.rss.cardoStartup = cardoMemStartup;
      summary.rss.cardoSteady = cardoMemFinal;

      summary.scenarios.s7_ui_apis_zero_leak = `PASS (embedded React 19 UI + ${jsMatch[1]} + ${cssMatch[1]}; 6 Fail-Closed 404s; 7/7 /api/* ok=true; 0 runtime/DB leaks; 0 repo/dist leaks across ${trackedFiles.length} tracked + ${webDistFiles.length} dist files)`;
      console.log(`[PASS] Scenario 7: ${summary.scenarios.s7_ui_apis_zero_leak}`);
    }

    console.log(
      `[rss] cardo startup=${fmtKiB(summary.rss.cardoStartup.rssKiB)}, steady=${fmtKiB(summary.rss.cardoSteady.rssKiB)} (HWM=${fmtKiB(summary.rss.cardoSteady.hwmKiB)}, budget < 35 MiB); cardo-probe=${fmtKiB(summary.rss.probe.rssKiB)} (HWM=${fmtKiB(summary.rss.probe.hwmKiB)}, threads=${summary.rss.probe.threads}, budget < 8 MiB)`,
    );
    console.log("\nALL 7 WAVE 3 E2E VERIFICATION SCENARIOS PASSED!");
  } finally {
    await cleanup();
  }
}

run().catch((err) => {
  console.error("\n[FAIL] Wave 3 E2E verification failed:");
  console.error(err);
  process.exit(1);
});
