/**
 * Shared process, HTTP, crypto, memory, and config-generation helpers for the
 * Cardo real-process offline E2E verification harness.
 */

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, "..", "..");

const TARGET_DIR = process.env.CARGO_TARGET_DIR
  ? path.resolve(process.env.CARGO_TARGET_DIR)
  : path.join(REPO_ROOT, "target");
export const CARDO_BIN = path.join(TARGET_DIR, "release", "cardo");
export const PROBE_BIN = path.join(TARGET_DIR, "release", "cardo-probe");

export const CARDO_RSS_BUDGET_KIB = 35 * 1024; // < 35 MiB
export const PROBE_RSS_BUDGET_KIB = 8 * 1024; // < 8 MiB

export const FAKE_OPENAI_PREFIX = ["sk", "-"].join("");

export function fmtMiB(bytes) {
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function fmtKiB(kib) {
  return `${kib} KiB (${(kib / 1024).toFixed(2)} MiB)`;
}

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function base64url(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

export function signProbeHmac(secret, timestamp, nonce, bodyBuf) {
  const hmac = crypto.createHmac("sha256", Buffer.from(secret, "utf8"));
  hmac.update(`${timestamp}.${nonce}.`);
  hmac.update(bodyBuf);
  return hmac.digest("hex");
}

export function signRs256Jwt(privateKey, header, payload) {
  const h = base64url(JSON.stringify(header));
  const p = base64url(JSON.stringify(payload));
  const signingInput = `${h}.${p}`;
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(signingInput);
  signer.end();
  const sig = base64url(signer.sign(privateKey));
  return `${signingInput}.${sig}`;
}

export function cleanEnv(extra = {}) {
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

export function readProcMemoryKiB(pid) {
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

export function reserveLoopbackPort() {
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

export function listenServer(server) {
  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      assert(addr && typeof addr === "object", "expected HTTP server address");
      resolve(addr.port);
    });
  });
}

export function closeServer(server) {
  return new Promise((resolve) => {
    if (!server || !server.listening) {
      resolve();
      return;
    }
    server.close(() => resolve());
  });
}

export function httpRequest({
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
    if (
      bodyBuf &&
      !Object.keys(reqHeaders).some((k) => k.toLowerCase() === "content-length")
    ) {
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

export async function waitForHealthz(port, timeoutMs = 15_000) {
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
  throw new Error(
    `cardo failed to become healthy within ${timeoutMs}ms: ${lastErr}`,
  );
}

export async function terminateProcess(proc) {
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

export function collectPortalServiceIds(hubData) {
  const ids = [];
  for (const grp of hubData?.groups ?? []) {
    for (const svc of grp?.services ?? []) {
      ids.push(svc.id);
    }
  }
  return ids;
}

export function buildConfigYaml({
  cardoPort,
  dataDir,
  adminTokenFile,
  probeHmacFile,
  oauthJwtFile,
  oauthCsrfFile,
  mockJwksPort,
  mockMcpPort,
  mockModelsPort,
  extraPortalService = false,
  extraPortalServiceId = "svc-hotswap-added",
  extraPortalServiceName = "Hot-Swapped Portal Service",
  allowApply = true,
  invalidPlaintextSecret = false,
  invalidWildcardBind = false,
  updateApiBase = "https://api.github.com",
  updatePubkeyHex = null,
  updateWindowStart = "03:00",
  updateWindowEnd = "05:00",
  updateMinIdleSecs = 120,
}) {
  const extraSvc = extraPortalService
    ? `        - id: "${extraPortalServiceId}"
          name: "${extraPortalServiceName}"
          local_url: "http://127.0.0.1:${mockMcpPort}"
`
    : "";

  const bindHost = invalidWildcardBind ? "0.0.0.0" : "127.0.0.1";
  const adminTokenRef = invalidPlaintextSecret
    ? "raw-plaintext-secret-forbidden"
    : `file:${adminTokenFile}`;

  const pubkeyLine = updatePubkeyHex
    ? `  publisher_pubkey_hex: "${updatePubkeyHex}"\n`
    : "";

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
  model_aliases:
    - alias: "cardo/e2e-fast"
      upstream_id: "mock-models"
      upstream_model: "upstream-fast-v1"
      context_window: 128000
      max_output_tokens: 8192
      allowed_efforts:
        - "low"
        - "medium"
      denied_efforts:
        - "high"
      rpm_limit: 2
      daily_budget_usd: 10.0
      enabled: true
      phase_note: "E2E northbound logical model contract"
    - alias: "cardo/e2e-broken"
      upstream_id: "mock-models"
      upstream_model: "upstream-broken-body"
      context_window: 128000
      max_output_tokens: 4096
      allowed_efforts:
        - "low"
      denied_efforts: []
      rpm_limit: 20
      daily_budget_usd: 10.0
      enabled: true
      phase_note: "E2E truncated upstream failure contract"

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
  allow_apply: ${allowApply}
  max_backups: 10

update:
  enabled: true
  repo: "example-org/cardo"
  api_base: "${updateApiBase}"
${pubkeyLine}  idle_window_start: "${updateWindowStart}"
  idle_window_end: "${updateWindowEnd}"
  min_idle_secs: ${updateMinIdleSecs}
`;
}
