#!/usr/bin/env node
/**
 * Cardo — Thin CLI Entrypoint for Real-Process Offline End-to-End Verification.
 *
 * Zero external dependencies (Node.js >= 22 ESM built-ins only).
 * Spawns ONLY isolated ephemeral loopback (127.0.0.1) mock servers + real release
 * `target/release/cardo` + real release `target/release/cardo-probe` against a
 * temporary directory, NEVER touching any host service or state.
 *
 * Usage:
 *   node scripts/verify-e2e.mjs                                # Run all 10 scenarios
 *   node scripts/verify-e2e.mjs --list                         # List scenario IDs
 *   node scripts/verify-e2e.mjs --scenario v1-models           # Run one scenario
 *   node scripts/verify-e2e.mjs --scenario v1-models,self-update
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  CARDO_BIN,
  CARDO_RSS_BUDGET_KIB,
  FAKE_OPENAI_PREFIX,
  PROBE_BIN,
  buildConfigYaml,
  cleanEnv,
  closeServer,
  fmtKiB,
  fmtMiB,
  listenServer,
  readProcMemoryKiB,
  reserveLoopbackPort,
  terminateProcess,
  waitForHealthz,
} from "./e2e/helpers.mjs";
import {
  createMockJwksServer,
  createMockMcpUpstream,
  createMockModelUpstream,
} from "./e2e/mocks.mjs";
import { SCENARIOS } from "./e2e/scenarios.mjs";

function parseCliArgs(argv) {
  let listOnly = false;
  const requested = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--list") {
      listOnly = true;
    } else if (arg === "-h" || arg === "--help") {
      console.log(`Usage: node scripts/verify-e2e.mjs [--list] [--scenario <id[,id...]>]

Available scenarios:
${SCENARIOS.map((s, idx) => `  ${String(idx + 1).padStart(2, " ")}. ${s.id.padEnd(20, " ")} ${s.title}`).join("\n")}
`);
      process.exit(0);
    } else if (arg === "--scenario") {
      const next = argv[i + 1];
      if (!next) {
        throw new Error("--scenario requires a scenario ID");
      }
      i += 1;
      for (const item of next.split(",")) {
        const trimmed = item.trim();
        if (trimmed) requested.push(trimmed);
      }
    } else if (arg.startsWith("--scenario=")) {
      const val = arg.slice("--scenario=".length);
      for (const item of val.split(",")) {
        const trimmed = item.trim();
        if (trimmed) requested.push(trimmed);
      }
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }

  return { listOnly, requested };
}

function selectScenarios(requested) {
  if (requested.length === 0) return SCENARIOS;
  const byId = new Map(SCENARIOS.map((s) => [s.id, s]));
  const selected = [];
  const seen = new Set();
  for (const id of requested) {
    const match = byId.get(id);
    if (!match) {
      throw new Error(
        `Unknown scenario '${id}'. Valid IDs: ${SCENARIOS.map((s) => s.id).join(", ")}`,
      );
    }
    if (!seen.has(id)) {
      seen.add(id);
      selected.push(match);
    }
  }
  return selected;
}

async function run() {
  const { listOnly, requested } = parseCliArgs(process.argv.slice(2));
  if (listOnly) {
    for (const [idx, sc] of SCENARIOS.entries()) {
      console.log(`${String(idx + 1).padStart(2, " ")}. ${sc.id} — ${sc.title}`);
    }
    return;
  }

  const activeScenarios = selectScenarios(requested);
  const summary = { binaries: {}, rss: {}, scenarios: {} };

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
  const fakeSecretToken = `${FAKE_OPENAI_PREFIX}testsecret1234567890abcdef`;
  const fakeEmail = "alice@example.com";
  const fakeKvSecret = "mysecretvalue123";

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
  const mockModels = createMockModelUpstream();
  let cardoProc = null;
  let cardoStderr = "";

  const cleanup = async () => {
    await terminateProcess(cardoProc);
    await closeServer(mockMcp.server);
    await closeServer(mockJwks.server);
    await closeServer(mockModels.server);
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
    const mockModelsPort = await listenServer(mockModels.server);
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
      mockModelsPort,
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
    summary.rss.cardoStartup = cardoMemStartup;
    console.log(
      `[boot] cardo healthy on 127.0.0.1:${cardoPort} (pid=${cardoProc.pid}, startup VmRSS=${fmtKiB(cardoMemStartup.rssKiB)})`,
    );

    const ctx = {
      cardoPort,
      cardoProc,
      cardoEnv,
      tmpDir,
      secretsDir,
      dataDir,
      configParams,
      mockMcp,
      mockJwks,
      mockModels,
      adminToken,
      adminHeaders: { Authorization: `Bearer ${adminToken}` },
      probeHmacFile,
      probeHmacSecret,
      oauthPassphrase,
      staticBearer,
      fakeSecretToken,
      fakeEmail,
      fakeKvSecret,
      runtimeSecretsToForbid: [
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
      ],
      backupCreated: false,
      summary,
    };

    for (const sc of activeScenarios) {
      await sc.run(ctx);
    }

    const cardoMemFinal = readProcMemoryKiB(cardoProc.pid);
    assert(
      cardoMemFinal.rssKiB !== null && cardoMemFinal.rssKiB < CARDO_RSS_BUDGET_KIB,
      `cardo final VmRSS ${cardoMemFinal.rssKiB} KiB exceeds 35 MiB budget`,
    );
    summary.rss.cardoSteady = cardoMemFinal;

    const probeNote = summary.rss.probe
      ? `; cardo-probe=${fmtKiB(summary.rss.probe.rssKiB)} (HWM=${fmtKiB(summary.rss.probe.hwmKiB)}, threads=${summary.rss.probe.threads}, budget < 8 MiB)`
      : "";
    console.log(
      `[rss] cardo startup=${fmtKiB(summary.rss.cardoStartup.rssKiB)}, steady=${fmtKiB(summary.rss.cardoSteady.rssKiB)} (HWM=${fmtKiB(summary.rss.cardoSteady.hwmKiB)}, budget < 35 MiB)${probeNote}`,
    );
    console.log(
      `\nALL ${activeScenarios.length} CARDO E2E VERIFICATION SCENARIOS PASSED!`,
    );
  } finally {
    await cleanup();
  }
}

run().catch((err) => {
  console.error("\n[FAIL] Cardo E2E verification failed:");
  console.error(err);
  process.exit(1);
});
