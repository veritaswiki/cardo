#!/usr/bin/env node
/**
 * Cardo — Reproducible Live-Process & Microbenchmark Suite (`scripts/bench-cardo.mjs`).
 *
 * Zero external dependencies (Node.js >= 22 ESM built-ins only).
 * Runs:
 *   1. Release-mode Rust hot-path microbenchmarks (`cardo-kernel --test perf_bench`)
 *   2. Real `target/release/cardo` live HTTP MCP proxy burst (32 concurrency × 2,000 reqs)
 *   3. Live embedded UI asset delivery (`GET /`, `/assets/index-*.js`, `/assets/index-*.css`)
 *      with `Accept-Encoding: gzip` + `ETag` / `304 Not Modified` detection
 *   4. Exact `target/release/cardo`, `target/release/cardo-probe`, and `web/dist` raw + gzip-9 sizes
 *
 * Strictly isolated to ephemeral `127.0.0.1:0` loopback ports and a temporary directory.
 * Never touches or modifies any running host service.
 *
 * Usage:
 *   node scripts/bench-cardo.mjs
 *   node scripts/bench-cardo.mjs --json
 *   node scripts/bench-cardo.mjs --concurrency 32 --requests 2000
 */

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import zlib from "node:zlib";
import {
  CARDO_BIN,
  PROBE_BIN,
  REPO_ROOT,
  buildConfigYaml,
  cleanEnv,
  closeServer,
  fmtKiB,
  fmtMiB,
  listenServer,
  readProcMemoryKiB,
  reserveLoopbackPort,
  sleep,
  terminateProcess,
  waitForHealthz,
} from "./e2e/helpers.mjs";

function parseArgs(argv) {
  let jsonOutput = false;
  let skipMicro = false;
  let concurrency = 32;
  let totalRequests = 2000;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json") {
      jsonOutput = true;
    } else if (arg === "--skip-micro") {
      skipMicro = true;
    } else if (arg === "--concurrency") {
      concurrency = Number.parseInt(argv[++i] ?? "", 10);
    } else if (arg.startsWith("--concurrency=")) {
      concurrency = Number.parseInt(arg.slice("--concurrency=".length), 10);
    } else if (arg === "--requests") {
      totalRequests = Number.parseInt(argv[++i] ?? "", 10);
    } else if (arg.startsWith("--requests=")) {
      totalRequests = Number.parseInt(arg.slice("--requests=".length), 10);
    } else if (arg === "-h" || arg === "--help") {
      console.log(
        "Usage: node scripts/bench-cardo.mjs [--json] [--skip-micro] [--concurrency 32] [--requests 2000]",
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }

  assert(
    Number.isInteger(concurrency) && concurrency >= 1 && concurrency <= 256,
    `Invalid --concurrency: ${concurrency}`,
  );
  assert(
    Number.isInteger(totalRequests) && totalRequests >= concurrency,
    `Invalid --requests: ${totalRequests}`,
  );

  return { jsonOutput, skipMicro, concurrency, totalRequests };
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil((p / 100) * sorted.length) - 1),
  );
  return sorted[idx];
}

function createFastMockMcpServer() {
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

  const toolsListBuf = Buffer.from(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 101,
      result: { tools: advertisedTools },
    }),
    "utf8",
  );

  const stats = {
    totalCalls: 0,
    badHeaderLeaks: 0,
    injectMissing: 0,
    authLeaks: 0,
  };

  const server = http.createServer((req, res) => {
    req.resume();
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
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": String(toolsListBuf.length),
        "Mcp-Session-Id": "bench-session-01",
      });
      res.end(toolsListBuf);
    });
  });

  return { server, stats, advertisedCount: advertisedTools.length };
}

function rawHttpRequest({ port, method = "GET", path: reqPath, headers = {}, body = null, agent }) {
  return new Promise((resolve, reject) => {
    const start = performance.now();
    const reqHeaders = { ...headers };
    if (body && reqHeaders["Content-Length"] === undefined) {
      reqHeaders["Content-Length"] = String(body.length);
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
          const elapsedMs = performance.now() - start;
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            raw: Buffer.concat(chunks),
            elapsedMs,
          });
        });
        res.on("error", reject);
      },
    );
    req.on("error", reject);
    if (body) {
      req.write(body);
    }
    req.end();
  });
}

function runRustMicrobenchmarks(log) {
  log("[1/4] Running release-mode Rust microbenchmarks (cardo-kernel --test perf_bench)...");
  const stdout = execFileSync(
    "cargo",
    [
      "test",
      "--release",
      "-p",
      "cardo-kernel",
      "--test",
      "perf_bench",
      "--",
      "--ignored",
      "--nocapture",
    ],
    {
      cwd: REPO_ROOT,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 16 * 1024 * 1024,
    },
  );

  const marker = "CARDO_BENCH_JSON:";
  const jsonLine = stdout
    .split(/\r?\n/)
    .find((line) => line.startsWith(marker));
  assert(
    jsonLine,
    `Failed to locate '${marker}' line in perf_bench output:\n${stdout}`,
  );
  return JSON.parse(jsonLine.slice(marker.length));
}

function walkFilesRecursive(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFilesRecursive(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out.sort();
}

function measureArtifactSizes() {
  assert(fs.existsSync(CARDO_BIN), `Missing release binary: ${CARDO_BIN}`);
  assert(fs.existsSync(PROBE_BIN), `Missing release binary: ${PROBE_BIN}`);

  const cardoBytes = fs.statSync(CARDO_BIN).size;
  const probeBytes = fs.statSync(PROBE_BIN).size;

  const webDistDir = path.join(REPO_ROOT, "web", "dist");
  const files = walkFilesRecursive(webDistDir).map((fullPath) => {
    const rawBuf = fs.readFileSync(fullPath);
    const gzBuf = zlib.gzipSync(rawBuf, { level: 9 });
    const rel = path.relative(webDistDir, fullPath).replaceAll("\\", "/");
    return {
      file: rel,
      raw_bytes: rawBuf.length,
      gzip9_bytes: gzBuf.length,
    };
  });

  const totalRaw = files.reduce((acc, f) => acc + f.raw_bytes, 0);
  const totalGzip9 = files.reduce((acc, f) => acc + f.gzip9_bytes, 0);
  const indexEntry = files.find((f) => f.file === "index.html") ?? null;
  const cssEntries = files.filter((f) => f.file.endsWith(".css"));
  const jsEntries = files.filter((f) => f.file.endsWith(".js"));

  return {
    cardo_bin_bytes: cardoBytes,
    cardo_bin_mib: round2(cardoBytes / (1024 * 1024)),
    cardo_probe_bin_bytes: probeBytes,
    cardo_probe_bin_mib: round2(probeBytes / (1024 * 1024)),
    web_dist: {
      total_raw_bytes: totalRaw,
      total_gzip9_bytes: totalGzip9,
      index_html_raw_bytes: indexEntry?.raw_bytes ?? 0,
      index_html_gzip9_bytes: indexEntry?.gzip9_bytes ?? 0,
      css_raw_bytes: cssEntries.reduce((a, f) => a + f.raw_bytes, 0),
      css_gzip9_bytes: cssEntries.reduce((a, f) => a + f.gzip9_bytes, 0),
      js_raw_bytes: jsEntries.reduce((a, f) => a + f.raw_bytes, 0),
      js_gzip9_bytes: jsEntries.reduce((a, f) => a + f.gzip9_bytes, 0),
      files,
    },
  };
}

async function measureUiAsset(port, assetPath, agent, iterations = 30) {
  const probe = await rawHttpRequest({
    port,
    method: "GET",
    path: assetPath,
    headers: { "Accept-Encoding": "gzip" },
    agent,
  });
  assert.equal(probe.status, 200, `GET ${assetPath} expected 200, got ${probe.status}`);

  const contentEncoding = probe.headers["content-encoding"] ?? null;
  const gzipActive = String(contentEncoding ?? "").toLowerCase().includes("gzip");
  const etag = probe.headers["etag"] ?? null;
  const etagActive = typeof etag === "string" && etag.length > 0;
  const uncompressedBuf = gzipActive ? zlib.gunzipSync(probe.raw) : probe.raw;

  let conditional304Status = null;
  let conditional304Active = false;
  let conditional304Bytes = null;
  if (etagActive) {
    const cond = await rawHttpRequest({
      port,
      method: "GET",
      path: assetPath,
      headers: {
        "Accept-Encoding": "gzip",
        "If-None-Match": etag,
      },
      agent,
    });
    conditional304Status = cond.status;
    conditional304Active = cond.status === 304;
    conditional304Bytes = cond.raw.length;
  }

  // Warmup + timed latency sample
  for (let i = 0; i < 3; i += 1) {
    await rawHttpRequest({
      port,
      method: "GET",
      path: assetPath,
      headers: { "Accept-Encoding": "gzip" },
      agent,
    });
  }
  const latencies = [];
  for (let i = 0; i < iterations; i += 1) {
    const resp = await rawHttpRequest({
      port,
      method: "GET",
      path: assetPath,
      headers: { "Accept-Encoding": "gzip" },
      agent,
    });
    assert.equal(resp.status, 200);
    latencies.push(resp.elapsedMs);
  }
  latencies.sort((a, b) => a - b);
  const meanMs = latencies.reduce((a, b) => a + b, 0) / latencies.length;

  return {
    path: assetPath,
    status: probe.status,
    transfer_bytes: probe.raw.length,
    uncompressed_bytes: uncompressedBuf.length,
    content_encoding: contentEncoding,
    gzip_active: gzipActive,
    etag,
    etag_active: etagActive,
    conditional_304_status: conditional304Status,
    conditional_304_active: conditional304Active,
    conditional_304_bytes: conditional304Bytes,
    latency_mean_ms: round2(meanMs),
    latency_p50_ms: round2(percentile(latencies, 50)),
    latency_p95_ms: round2(percentile(latencies, 95)),
    uncompressed_text: uncompressedBuf.toString("utf8"),
  };
}

async function runLiveBenchmarks({ concurrency, totalRequests }, log) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cardo-bench-"));
  const secretsDir = path.join(tmpDir, "secrets");
  fs.mkdirSync(secretsDir, { mode: 0o700 });
  const dataDir = path.join(tmpDir, "data");

  const adminToken = "bench-admin-token-0123456789abcdef";
  const probeHmacSecret = "bench-probe-hmac-secret-0123456789";
  const oauthJwtSecret = "bench-oauth-jwt-secret-0123456789";
  const oauthCsrfSecret = "bench-oauth-csrf-secret-0123456789";
  const oauthPassphrase = "bench-passphrase-987654321";
  const staticBearer = "bench-static-bearer-token-abcdef012345";

  const adminTokenFile = path.join(secretsDir, "admin.token");
  const probeHmacFile = path.join(secretsDir, "probe-hmac.key");
  const oauthJwtFile = path.join(secretsDir, "oauth-jwt.key");
  const oauthCsrfFile = path.join(secretsDir, "oauth-csrf.key");
  fs.writeFileSync(adminTokenFile, `${adminToken}\n`, { mode: 0o600 });
  fs.writeFileSync(probeHmacFile, `${probeHmacSecret}\n`, { mode: 0o600 });
  fs.writeFileSync(oauthJwtFile, `${oauthJwtSecret}\n`, { mode: 0o600 });
  fs.writeFileSync(oauthCsrfFile, `${oauthCsrfSecret}\n`, { mode: 0o600 });

  const mockMcp = createFastMockMcpServer();
  const agent = new http.Agent({
    keepAlive: true,
    maxSockets: Math.max(64, concurrency * 2),
  });
  let cardoProc = null;
  let cardoStderr = "";

  const cleanup = async () => {
    agent.destroy();
    await terminateProcess(cardoProc);
    await closeServer(mockMcp.server);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  };

  try {
    const mockMcpPort = await listenServer(mockMcp.server);
    const dummyUnusedPort = await reserveLoopbackPort();
    const cardoPort = await reserveLoopbackPort();

    const configYaml = buildConfigYaml({
      cardoPort,
      dataDir,
      adminTokenFile,
      probeHmacFile,
      oauthJwtFile,
      oauthCsrfFile,
      mockJwksPort: dummyUnusedPort,
      mockMcpPort,
      mockModelsPort: dummyUnusedPort,
    });
    const configPath = path.join(tmpDir, "cardo.yaml");
    fs.writeFileSync(configPath, configYaml, { mode: 0o600 });

    const env = cleanEnv({
      CARDO_OAUTH_PASSPHRASE: oauthPassphrase,
      CARDO_DESKTOP_BEARER: staticBearer,
    });

    log("[2/4] Booting isolated release target/release/cardo for live MCP burst...");
    cardoProc = spawn(CARDO_BIN, ["--config", configPath], {
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    cardoProc.stderr.on("data", (chunk) => {
      cardoStderr += chunk.toString("utf8");
    });

    const healthInit = await waitForHealthz(cardoPort);
    assert.equal(healthInit.modules_healthy, true, "all 8 modules must be healthy");
    assert.equal(healthInit.active_streams, 0, "initial active_streams must be 0");

    const reqBody = Buffer.from(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 101,
        method: "tools/list",
        params: {},
      }),
      "utf8",
    );
    const reqHeaders = {
      Authorization: `Bearer ${staticBearer}`,
      "Content-Type": "application/json",
      "x-nmem-space-protocol": "exact-v1",
    };

    // Warmup burst (64 requests across 8 workers) + strict semantic verification
    const warmupWorkers = Array.from({ length: 8 }, async () => {
      for (let i = 0; i < 8; i += 1) {
        const resp = await rawHttpRequest({
          port: cardoPort,
          method: "POST",
          path: "/mcp/nmem-readonly",
          headers: reqHeaders,
          body: reqBody,
          agent,
        });
        assert.equal(resp.status, 200, `warmup expected 200, got ${resp.status}`);
        const parsed = JSON.parse(resp.raw.toString("utf8"));
        assert.equal(
          parsed?.result?.tools?.length,
          5,
          `expected 16->5 pruned tools, got ${parsed?.result?.tools?.length}`,
        );
      }
    });
    await Promise.all(warmupWorkers);
    assert.equal(mockMcp.stats.badHeaderLeaks, 0, "bad header leaked during warmup");
    assert.equal(mockMcp.stats.injectMissing, 0, "inject header missing during warmup");
    assert.equal(mockMcp.stats.authLeaks, 0, "client auth leaked during warmup");

    // Allow warmup pulses to flush before capturing pre-burst snapshot
    await sleep(150);
    const healthBeforeResp = await rawHttpRequest({
      port: cardoPort,
      path: "/healthz",
      agent,
    });
    const healthBefore = JSON.parse(healthBeforeResp.raw.toString("utf8")).data;
    const rssBefore = readProcMemoryKiB(cardoProc.pid);

    // Timed 32-concurrency × 2,000-request MCP proxy burst
    log(
      `      Executing live MCP proxy burst (${concurrency} concurrency × ${totalRequests} requests)...`,
    );
    const latenciesMs = new Array(totalRequests);
    let issued = 0;
    let errors = 0;
    let pruneMismatches = 0;
    const errorSamples = [];

    const burstStart = performance.now();
    const workers = Array.from({ length: concurrency }, async () => {
      while (true) {
        const idx = issued;
        if (idx >= totalRequests) break;
        issued += 1;

        try {
          const resp = await rawHttpRequest({
            port: cardoPort,
            method: "POST",
            path: "/mcp/nmem-readonly",
            headers: reqHeaders,
            body: reqBody,
            agent,
          });
          latenciesMs[idx] = resp.elapsedMs;
          if (resp.status !== 200) {
            errors += 1;
            if (errorSamples.length < 5) {
              errorSamples.push(`status=${resp.status}`);
            }
          } else if (idx % 20 === 0) {
            const parsed = JSON.parse(resp.raw.toString("utf8"));
            if (parsed?.result?.tools?.length !== 5) {
              pruneMismatches += 1;
            }
          } else {
            const txt = resp.raw.toString("utf8");
            if (!txt.includes("memory_search") || txt.includes("memory_delete")) {
              pruneMismatches += 1;
            }
          }
        } catch (err) {
          latenciesMs[idx] = 0;
          errors += 1;
          if (errorSamples.length < 5) {
            errorSamples.push(String(err.message ?? err));
          }
        }
      }
    });
    await Promise.all(workers);
    const burstElapsedMs = performance.now() - burstStart;
    const rssAfterBurst = readProcMemoryKiB(cardoProc.pid);

    // Wait briefly for in-flight streams & pulse drain to settle
    let healthAfter = null;
    for (let i = 0; i < 40; i += 1) {
      const hz = await rawHttpRequest({ port: cardoPort, path: "/healthz", agent });
      healthAfter = JSON.parse(hz.raw.toString("utf8")).data;
      if (healthAfter.active_streams === 0) break;
      await sleep(50);
    }
    const rssAfterSettle = readProcMemoryKiB(cardoProc.pid);

    const validLatencies = latenciesMs.filter((v) => typeof v === "number" && v > 0);
    validLatencies.sort((a, b) => a - b);
    const meanMs =
      validLatencies.length > 0
        ? validLatencies.reduce((a, b) => a + b, 0) / validLatencies.length
        : 0;
    const rps = (totalRequests / burstElapsedMs) * 1000;

    assert.equal(
      errors,
      0,
      `Live MCP burst had ${errors} errors (samples: ${errorSamples.join(", ")})\n${cardoStderr}`,
    );
    assert.equal(pruneMismatches, 0, `Detected ${pruneMismatches} tool-pruning mismatches`);
    assert.equal(mockMcp.stats.badHeaderLeaks, 0, "x-nmem-space-protocol leaked to upstream");
    assert.equal(mockMcp.stats.injectMissing, 0, "injected header missing on upstream");
    assert.equal(mockMcp.stats.authLeaks, 0, "client Authorization leaked to upstream");
    assert.equal(healthAfter.active_streams, 0, "active_streams must return to 0 after burst");

    const liveMcpProxy = {
      concurrency,
      total_requests: totalRequests,
      duration_ms: round2(burstElapsedMs),
      rps: round2(rps),
      p50_ms: round2(percentile(validLatencies, 50)),
      p95_ms: round2(percentile(validLatencies, 95)),
      p99_ms: round2(percentile(validLatencies, 99)),
      mean_ms: round2(meanMs),
      min_ms: round2(validLatencies[0] ?? 0),
      max_ms: round2(validLatencies.at(-1) ?? 0),
      errors,
      prune_mismatches: pruneMismatches,
      dropped_events_before: healthBefore.dropped_events,
      dropped_events_after: healthAfter.dropped_events,
      dropped_events_delta: healthAfter.dropped_events - healthBefore.dropped_events,
      active_streams_after: healthAfter.active_streams,
      rss_before_kib: rssBefore.rssKiB,
      rss_after_burst_kib: rssAfterBurst.rssKiB,
      rss_after_settle_kib: rssAfterSettle.rssKiB,
      hwm_after_kib: rssAfterSettle.hwmKiB,
      threads: rssAfterSettle.threads,
    };

    // Step 3: Live embedded UI delivery (`GET /`, `/assets/index-*.js`, `/assets/index-*.css`)
    log("[3/4] Measuring live embedded UI delivery (gzip + ETag/304)...");
    const indexAsset = await measureUiAsset(cardoPort, "/", agent, 25);
    const jsMatch = indexAsset.uncompressed_text.match(/src="(\/assets\/index-[^"]+\.js)"/);
    const cssMatch = indexAsset.uncompressed_text.match(/href="(\/assets\/index-[^"]+\.css)"/);
    assert(jsMatch?.[1], "Embedded index.html must reference /assets/index-*.js");
    assert(cssMatch?.[1], "Embedded index.html must reference /assets/index-*.css");

    const jsAsset = await measureUiAsset(cardoPort, jsMatch[1], agent, 50);
    const cssAsset = await measureUiAsset(cardoPort, cssMatch[1], agent, 30);

    const stripText = ({ uncompressed_text: _ignored, ...rest }) => rest;
    const liveUiAssets = {
      index_html: stripText(indexAsset),
      js_bundle: stripText(jsAsset),
      css_bundle: stripText(cssAsset),
    };

    return { liveMcpProxy, liveUiAssets };
  } finally {
    await cleanup();
  }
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

function printHumanSummary(report) {
  console.log(`\n=== Cardo Benchmark Report (commit ${report.git_sha}, ${report.timestamp}) ===`);

  if (report.micro) {
    const m = report.micro;
    console.log("\n[1] Rust Release Microbenchmarks");
    console.log(
      `  redact_text (clean line)       : ${m.redact_clean_line_ns.toFixed(2)} ns/op  (${Math.round(m.redact_clean_ops_sec).toLocaleString()} ops/s)`,
    );
    console.log(
      `  redact_text (secret line)      : ${m.redact_secret_line_ns.toFixed(2)} ns/op  (${Math.round(m.redact_secret_ops_sec).toLocaleString()} ops/s)`,
    );
    console.log(
      `  ai_pipe (match+inspect+rewrite): ${m.ai_pipe_inspect_rewrite_ns.toFixed(2)} ns/op  (${Math.round(m.ai_pipe_ops_sec).toLocaleString()} ops/s)`,
    );
    console.log(
      `  sqlite pulse ingest (5,000 ev) : ${m.sqlite_pulse_ingest_ms.toFixed(2)} ms  (${Math.round(m.sqlite_pulse_ingest_events_sec).toLocaleString()} events/s, mode=${m.sqlite_pulse_ingest_mode})`,
    );
    console.log(
      `  sqlite log query (50k rows)    : ${m.sqlite_log_query_50k_ms.toFixed(2)} ms/query  (matched=${m.sqlite_log_query_50k_matched}, returned=${m.sqlite_log_query_50k_returned})`,
    );
    console.log(
      `  vault_ref file resolve (0600)  : ${m.vault_ref_file_resolve_ns.toFixed(2)} ns/op  (${Math.round(m.vault_ref_ops_sec).toLocaleString()} ops/s)`,
    );
  }

  const p = report.live_mcp_proxy;
  console.log(
    `\n[2] Live HTTP MCP Proxy Burst (${p.concurrency} concurrency × ${p.total_requests} requests)`,
  );
  console.log(
    `  Throughput : ${p.rps.toFixed(2)} req/s  (${p.duration_ms.toFixed(2)} ms total, errors=${p.errors})`,
  );
  console.log(
    `  Latency    : p50=${p.p50_ms.toFixed(2)} ms · p95=${p.p95_ms.toFixed(2)} ms · p99=${p.p99_ms.toFixed(2)} ms · mean=${p.mean_ms.toFixed(2)} ms`,
  );
  console.log(
    `  Pulses/RSS : dropped_events_delta=${p.dropped_events_delta} (before=${p.dropped_events_before}, after=${p.dropped_events_after}) · active_streams=${p.active_streams_after}`,
  );
  console.log(
    `  Memory     : before=${fmtKiB(p.rss_before_kib)} -> after=${fmtKiB(p.rss_after_settle_kib)} (HWM=${fmtKiB(p.hwm_after_kib)}, threads=${p.threads})`,
  );

  const u = report.live_ui_assets;
  console.log("\n[3] Live Embedded UI Asset Delivery (Accept-Encoding: gzip)");
  for (const [label, a] of [
    ["GET /", u.index_html],
    [`GET ${u.js_bundle.path}`, u.js_bundle],
    [`GET ${u.css_bundle.path}`, u.css_bundle],
  ]) {
    console.log(
      `  ${label.padEnd(34, " ")} : transfer=${a.transfer_bytes.toLocaleString()} B (raw=${a.uncompressed_bytes.toLocaleString()} B) · gzip=${a.gzip_active} · etag=${a.etag_active} · 304=${a.conditional_304_active} · mean=${a.latency_mean_ms.toFixed(2)} ms`,
    );
  }

  const s = report.sizes;
  console.log("\n[4] Binary & Web Bundle Sizes");
  console.log(
    `  target/release/cardo       : ${s.cardo_bin_bytes.toLocaleString()} B (${fmtMiB(s.cardo_bin_bytes)})`,
  );
  console.log(
    `  target/release/cardo-probe : ${s.cardo_probe_bin_bytes.toLocaleString()} B (${fmtMiB(s.cardo_probe_bin_bytes)})`,
  );
  console.log(
    `  web/dist (on disk)         : raw=${s.web_dist.total_raw_bytes.toLocaleString()} B · gzip-9=${s.web_dist.total_gzip9_bytes.toLocaleString()} B (html=${s.web_dist.index_html_raw_bytes}/${s.web_dist.index_html_gzip9_bytes}, css=${s.web_dist.css_raw_bytes}/${s.web_dist.css_gzip9_bytes}, js=${s.web_dist.js_raw_bytes}/${s.web_dist.js_gzip9_bytes})`,
  );
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const log = opts.jsonOutput ? (...a) => console.error(...a) : (...a) => console.log(...a);

  const micro = opts.skipMicro ? null : runRustMicrobenchmarks(log);
  const { liveMcpProxy, liveUiAssets } = await runLiveBenchmarks(opts, log);
  log("[4/4] Measuring release binary and web/dist sizes...");
  const sizes = measureArtifactSizes();

  const report = {
    git_sha: getGitSha(),
    timestamp: new Date().toISOString(),
    node_version: process.version,
    cpu_cores: os.cpus().length,
    micro,
    live_mcp_proxy: liveMcpProxy,
    live_ui_assets: liveUiAssets,
    sizes,
  };

  if (opts.jsonOutput) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printHumanSummary(report);
  }
}

main().catch((err) => {
  console.error("\n[FAIL] Cardo benchmark failed:");
  console.error(err);
  process.exit(1);
});
