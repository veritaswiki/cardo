/**
 * All 11 Cardo real-process offline E2E verification scenarios:
 *   1. mcp-pruning               — Virtual MCP tool pruning & write blocking
 *   2. header-sanitization       — Bad-header stripping & header injection
 *   3. oauth21-amp-jwt           — OAuth 2.1 + PKCE + refresh replay + Amp RS256 JWKS + dual 401
 *   4. probe-hmac                — Edge probe HMAC-SHA256 + redacted SQLite logs (incl. source=probe) + live RSS
 *   5. control-mcp               — Cardo MCP /cardo/mcp 3-tier guardrails + hot-swap + rollback
 *   6. ed25519-sse-perms         — Module Ed25519 verify + pack-release + SSE active_streams + 0700/0600 perms
 *   7. ui-and-scan               — Embedded UI + 7/7 UI APIs + zero-dup diagnostics + shared static scan
 *   8. v1-models                 — /v1/models & /v1/chat/completions alias routing, effort deny 403, RPM 429, broken upstream 502
 *   9. http-control              — HTTP /api/control/{plan,apply,rollback}, recent_plans survival across hot-reload, allow_apply=false 403
 *  10. self-update               — Mock GitHub releases + signed Ed25519 delta self-update (cardo & cardo-probe) + live SSE IdleGate deferral + .bak rollback
 *  11. multi-tenant-accounts-sso — Multi-tenant accounts (Argon2id + 429 rate-limit), Google/GitHub SSO (PKCE + /user/emails + CSRF), Workspaces/RBAC, PAT Yang proxy & instant revocation, zero secret leak
 */

import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
import {
  CARDO_BIN,
  CARDO_RSS_BUDGET_KIB,
  FAKE_OPENAI_PREFIX,
  PROBE_BIN,
  PROBE_RSS_BUDGET_KIB,
  REPO_ROOT,
  base64url,
  buildConfigYaml,
  cleanEnv,
  closeServer,
  collectPortalServiceIds,
  fmtKiB,
  httpRequest,
  listenServer,
  readProcMemoryKiB,
  reserveLoopbackPort,
  sha256Hex,
  signProbeHmac,
  signRs256Jwt,
  sleep,
  terminateProcess,
  waitForHealthz,
} from "./helpers.mjs";
import {
  createMockGithubReleasesServer,
  createMockOAuthIdpServer,
} from "./mocks.mjs";
import { runStaticGovernanceScan } from "./static-scan.mjs";

async function scenarioMcpPruning(ctx) {
  const { cardoPort, mockMcp, staticBearer, summary } = ctx;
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

  summary.scenarios.s1_mcp_pruning = `PASS (pruned ${mockMcp.advertisedCount} -> ${tools.length} tools; 3 write/unallowed calls blocked with 403 policy_blocked & 0 upstream hits)`;
  console.log(`[PASS] Scenario 1 (mcp-pruning): ${summary.scenarios.s1_mcp_pruning}`);
}

async function scenarioHeaderSanitization(ctx) {
  const { cardoPort, mockMcp, staticBearer, summary } = ctx;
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
  assert.equal(
    hdrResp.status,
    200,
    `header sanitization request expected 200, got ${hdrResp.status}`,
  );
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
  console.log(`[PASS] Scenario 2 (header-sanitization): ${summary.scenarios.s2_header_sanitization}`);
}

async function scenarioOauth21AndAmpJwt(ctx) {
  const { cardoPort, mockJwks, oauthPassphrase, staticBearer, summary } = ctx;
  const baseIssuer = `http://127.0.0.1:${cardoPort}`;
  const resourceA = `${baseIssuer}/mcp/oauth-a`;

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

  const badPassResp = await httpRequest({
    port: cardoPort,
    method: "POST",
    path: "/oauth/authorize",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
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
    }).toString(),
  });
  assert.equal(badPassResp.status, 403, "wrong passphrase must be rejected with 403");

  const postAuthResp = await httpRequest({
    port: cardoPort,
    method: "POST",
    path: "/oauth/authorize",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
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
    }).toString(),
  });
  assert.equal(postAuthResp.status, 302, `POST /oauth/authorize expected 302, got ${postAuthResp.status}`);
  const parsedLoc = new URL(String(postAuthResp.headers["location"] ?? ""));
  const authCode = parsedLoc.searchParams.get("code");
  assert(authCode && authCode.length >= 20, "302 redirect must contain authorization code");
  assert.equal(parsedLoc.searchParams.get("state"), stateNonce, "302 redirect state must match");
  assert.equal(parsedLoc.searchParams.get("iss"), baseIssuer, "302 redirect must include RFC 9207 iss");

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

  for (const route of ["/mcp/nmem-readonly", "/mcp/oauth-a", "/mcp/amp"]) {
    const missingResp = await httpRequest({
      port: cardoPort,
      method: "POST",
      path: route,
      headers: { "Content-Type": "application/json" },
      body: mcpListBody,
    });
    assert.equal(missingResp.status, 401, `missing auth on ${route} must return 401`);
    assert(missingResp.headers["www-authenticate"], `missing auth on ${route} must return WWW-Authenticate`);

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
    assert(wrongResp.headers["www-authenticate"], `wrong bearer on ${route} must return WWW-Authenticate`);
  }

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
    assert.equal(crossResp.status, 401, `static bearer on ${crossRoute} must return 401`);
  }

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
  assert.equal(ampOkResp.status, 200, `valid RS256 Amp JWT expected 200, got ${ampOkResp.status}: ${ampOkResp.text}`);
  assert(mockJwks.getFetchCount() >= 1, "cardo must fetch JWKS from local mock JWKS server");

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

  summary.scenarios.s3_oauth21_amp_jwt =
    "PASS (RFC 9728/8414/7591/9207/8707 + PKCE S256 + refresh rotation & replay family revoke + Amp RS256 JWKS valid=200 / tampered=401 / wrong-aud=401 + dual 401 isolation)";
  console.log(`[PASS] Scenario 3 (oauth21-amp-jwt): ${summary.scenarios.s3_oauth21_amp_jwt}`);
}

async function scenarioProbeHmac(ctx) {
  const {
    cardoPort,
    tmpDir,
    probeHmacFile,
    probeHmacSecret,
    adminHeaders,
    fakeSecretToken,
    fakeEmail,
    fakeKvSecret,
    summary,
  } = ctx;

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

  let probeDaemonProc = null;
  try {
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

    // Verify SQLite-backed /api/logs queries (both node_id=edge-e2e-01 and source=probe)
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

    // Batch B2 regression check: source=probe queries SQLite canonical store cleanly
    const bySourceProbe = await httpRequest({
      port: cardoPort,
      path: "/api/logs?source=probe&limit=50",
      headers: adminHeaders,
    });
    assert.equal(bySourceProbe.status, 200, `/api/logs?source=probe expected 200, got ${bySourceProbe.status}`);
    const probeSourceEntries = bySourceProbe.json?.data?.entries ?? [];
    assert(
      probeSourceEntries.some((e) => String(e.message).includes("e2e-probe-sentinel")),
      "/api/logs?source=probe must return SQLite-ingested probe logs",
    );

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

    summary.scenarios.s4_probe_hmac = `PASS (probe VmRSS=${fmtKiB(probeMem.rssKiB)}, threads=${probeMem.threads}; edge-e2e-01 reachable; ${entries.length} logs redacted & queryable via source=probe; tampered/replayed/stale HMAC -> 401)`;
    console.log(`[PASS] Scenario 4 (probe-hmac): ${summary.scenarios.s4_probe_hmac}`);
  } finally {
    await terminateProcess(probeDaemonProc);
  }
}

async function scenarioControlMcp(ctx) {
  const { cardoPort, adminHeaders, configParams, summary } = ctx;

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

  const unauthCtrl = await controlMcpCall(
    { jsonrpc: "2.0", id: 500, method: "initialize", params: {} },
    false,
  );
  assert.equal(unauthCtrl.status, 401, "/cardo/mcp without admin auth must return 401");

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

  const hubBeforeApply = await httpRequest({
    port: cardoPort,
    path: "/api/hub",
    headers: adminHeaders,
  });
  assert.equal(hubBeforeApply.status, 200);
  const svcsBeforeApply = collectPortalServiceIds(hubBeforeApply.json?.data);
  assert(svcsBeforeApply.includes("svc-initial"));
  assert(!svcsBeforeApply.includes("svc-hotswap-added"), "L2 plan_config must NOT mutate live /api/hub");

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
  ctx.backupCreated = true;

  const hubAfterApply = await httpRequest({
    port: cardoPort,
    path: "/api/hub",
    headers: adminHeaders,
  });
  assert.equal(hubAfterApply.status, 200);
  assert(
    collectPortalServiceIds(hubAfterApply.json?.data).includes("svc-hotswap-added"),
    "live /api/hub must immediately reflect hot-swapped service WITHOUT restarting cardo",
  );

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

  summary.scenarios.s5_control_mcp = `PASS (L1 status OK; L2 rejected plaintext secret & 0.0.0.0, planned ${planId} with 0 live mutation; L3 apply hot-swapped live /api/hub; L3 rollback reverted cleanly)`;
  console.log(`[PASS] Scenario 5 (control-mcp): ${summary.scenarios.s5_control_mcp}`);
}

async function scenarioEd25519SsePerms(ctx) {
  const { cardoPort, tmpDir, secretsDir, dataDir, mockMcp, staticBearer, summary } = ctx;

  const { publicKey: edPub, privateKey: edPriv } = crypto.generateKeyPairSync("ed25519");
  const spkiDer = edPub.export({ type: "spki", format: "der" });
  const pkcs8Der = edPriv.export({ type: "pkcs8", format: "der" });
  const pubkeyHex = spkiDer.subarray(spkiDer.length - 32).toString("hex");
  const seedHex = pkcs8Der.subarray(pkcs8Der.length - 32).toString("hex");

  const artifactPath = path.join(tmpDir, "e2e-module.wasm");
  const artifactData = Buffer.from("cardo-e2e-module-binary-payload-v1");
  fs.writeFileSync(artifactPath, artifactData);
  const artifactSha = sha256Hex(artifactData);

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

  const manifestObj = { ...canonicalObj, ed25519_sig: sigHex };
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
  assert.equal(JSON.parse(verifyOut).verified, true, "cardo module verify must return verified=true");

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
  assert(fs.existsSync(path.join(releaseOutDir, "release-manifest.json")), "release-manifest.json must exist");
  assert(fs.existsSync(path.join(releaseOutDir, "SHA256SUMS")), "SHA256SUMS must exist");
  assert.equal(packJson.manifest.deltas[0].patch_ed25519_sig.length, 128);

  // Live SSE active_streams tracking (>= 1 while open, 0 after close)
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
  assert(activeDuringSse >= 1, `expected active_streams >= 1 during open SSE stream, got ${activeDuringSse}`);
  assert.equal(idleGateDuringSse, false, "idle_gate_ready must be false while SSE stream is active");

  let activeAfterSse = -1;
  for (let i = 0; i < 20; i += 1) {
    const hzAfter = await httpRequest({ port: cardoPort, path: "/healthz" });
    activeAfterSse = hzAfter.json?.data?.active_streams ?? -1;
    if (activeAfterSse === 0) break;
    await sleep(50);
  }
  assert.equal(activeAfterSse, 0, `active_streams must return to 0 after SSE close, got ${activeAfterSse}`);

  const dataDirMode = fs.statSync(dataDir).mode & 0o777;
  assert.equal(dataDirMode, 0o700, `data_dir must be 0700, got ${dataDirMode.toString(8)}`);
  const dbPath = path.join(dataDir, "cardo.db");
  assert(fs.existsSync(dbPath), "cardo.db must exist");
  assert.equal(fs.statSync(dbPath).mode & 0o777, 0o600, "cardo.db must be 0600");

  let backupCount = 0;
  const backupsDir = path.join(dataDir, "backups");
  if (ctx.backupCreated || fs.existsSync(backupsDir)) {
    assert(fs.existsSync(backupsDir), "data_dir/backups must exist after apply_plan");
    assert.equal(fs.statSync(backupsDir).mode & 0o777, 0o700, "backups dir must be 0700");
    const backupFiles = fs.readdirSync(backupsDir);
    assert(backupFiles.length >= 1, "at least 1 config backup must exist");
    backupCount = backupFiles.length;
    for (const bf of backupFiles) {
      assert.equal(fs.statSync(path.join(backupsDir, bf)).mode & 0o777, 0o600, `backup ${bf} must be 0600`);
    }
  }

  const oauthStatePath = path.join(dataDir, "oauth-state.json");
  if (fs.existsSync(oauthStatePath)) {
    assert.equal(fs.statSync(oauthStatePath).mode & 0o777, 0o600, "oauth-state.json must be 0600");
  }

  summary.scenarios.s6_ed25519_sse_perms = `PASS (module verify valid=0 / tampered=non-zero; pack-release emitted ${deltaName}; SSE active_streams 0->${activeDuringSse}->0 & idle_gate=false; data_dir=0700, cardo.db=0600, ${backupCount} backups=0600)`;
  console.log(`[PASS] Scenario 6 (ed25519-sse-perms): ${summary.scenarios.s6_ed25519_sse_perms}`);
}

async function scenarioUiAndScan(ctx) {
  const { cardoPort, cardoProc, dataDir, adminHeaders, runtimeSecretsToForbid, summary } = ctx;

  const uiResp = await httpRequest({ port: cardoPort, path: "/" });
  assert.equal(uiResp.status, 200, "GET / expected 200");
  assert(String(uiResp.headers["content-type"] ?? "").includes("text/html"), "GET / must return text/html");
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

  const apiEndpoints = [
    "/api/hub",
    "/api/network",
    "/api/ai-connect",
    "/api/logs",
    "/api/diagnostics",
    "/api/modules",
    "/api/update/status",
  ];
  let diagnosticsPayload = null;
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
    if (ep === "/api/diagnostics") {
      diagnosticsPayload = resp.json.data;
    }
    for (const secret of runtimeSecretsToForbid) {
      assert(!resp.text.includes(secret), `SECRET LEAK in ${ep} response`);
    }
  }

  // Batch B2 regression check: zero duplicate alerts or error log IDs in /api/diagnostics
  assert(diagnosticsPayload, "/api/diagnostics payload must be captured");
  const alertIds = (diagnosticsPayload.alerts ?? []).map((a) => a.id);
  assert.equal(
    new Set(alertIds).size,
    alertIds.length,
    `duplicate alert IDs detected in /api/diagnostics: ${alertIds.join(", ")}`,
  );
  const diagErrIds = (diagnosticsPayload.recent_errors ?? [])
    .map((e) => e.id)
    .filter((id) => id !== null && id !== undefined);
  assert.equal(
    new Set(diagErrIds).size,
    diagErrIds.length,
    "duplicate recent_errors IDs detected in /api/diagnostics",
  );

  const dbText = fs.readFileSync(path.join(dataDir, "cardo.db")).toString("latin1");
  for (const secret of runtimeSecretsToForbid) {
    assert(!dbText.includes(secret), "SECRET LEAK in runtime cardo.db");
  }

  // Shared SSOT static governance & zero-leak scan (reused with scripts/check-governance.mjs)
  const { findings, stats } = runStaticGovernanceScan({
    rootDir: REPO_ROOT,
    requireDistFresh: true,
  });
  assert.deepEqual(findings, [], `Static governance scan failed:\n${findings.join("\n")}`);

  const exampleValOut = execFileSync(
    CARDO_BIN,
    ["validate", "--config", path.join(REPO_ROOT, "cardo.example.yaml"), "--json"],
    { env: cleanEnv(), encoding: "utf8" },
  );
  assert.equal(JSON.parse(exampleValOut).valid, true, "cardo.example.yaml must pass cardo validate");

  for (const spaRoute of ["/network", "/ai-connect", "/logs"]) {
    const spaResp = await httpRequest({ port: cardoPort, path: spaRoute });
    assert.equal(spaResp.status, 200, `SPA route ${spaRoute} expected 200`);
    assert(spaResp.text.includes('<div id="root">'), `SPA route ${spaRoute} must return React 19 index.html`);
  }

  const cardoMemFinal = readProcMemoryKiB(cardoProc.pid);
  assert(
    cardoMemFinal.rssKiB !== null && cardoMemFinal.rssKiB < CARDO_RSS_BUDGET_KIB,
    `cardo steady-state VmRSS ${cardoMemFinal.rssKiB} KiB exceeds 35 MiB budget`,
  );
  summary.rss.cardoSteady = cardoMemFinal;

  summary.scenarios.s7_ui_and_scan = `PASS (embedded React 19 UI + ${jsMatch[1]} + ${cssMatch[1]}; 6 Fail-Closed 404s; 7/7 /api/* ok=true; 0 dup alerts/errors; 0 runtime/DB/repo leaks across ${stats.scannedFiles} files + ${stats.distFiles} dist assets)`;
  console.log(`[PASS] Scenario 7 (ui-and-scan): ${summary.scenarios.s7_ui_and_scan}`);
}

async function scenarioV1Models(ctx) {
  const { cardoPort, adminHeaders, mockModels, summary } = ctx;

  // Unauthenticated /v1/models -> 401
  const unauthModels = await httpRequest({ port: cardoPort, path: "/v1/models" });
  assert.equal(unauthModels.status, 401, "unauthenticated GET /v1/models must return 401");

  // Authenticated GET /v1/models lists enabled logical aliases
  const modelsResp = await httpRequest({
    port: cardoPort,
    path: "/v1/models",
    headers: adminHeaders,
  });
  assert.equal(modelsResp.status, 200, `GET /v1/models expected 200, got ${modelsResp.status}`);
  const modelIds = (modelsResp.json?.data ?? []).map((m) => m.id);
  assert(modelIds.includes("cardo/e2e-fast"), "/v1/models must advertise cardo/e2e-fast");
  assert(modelIds.includes("cardo/e2e-broken"), "/v1/models must advertise cardo/e2e-broken");

  const chatHeaders = {
    ...adminHeaders,
    "Content-Type": "application/json",
  };

  // Denied effort ("high") -> 403 policy_blocked BEFORE hitting upstream
  const upstreamCallsBeforeDeny = mockModels.requests.length;
  const denyEffortResp = await httpRequest({
    port: cardoPort,
    method: "POST",
    path: "/v1/chat/completions",
    headers: chatHeaders,
    body: JSON.stringify({
      model: "cardo/e2e-fast",
      reasoning_effort: "high",
      messages: [{ role: "user", content: "ping" }],
    }),
  });
  assert.equal(denyEffortResp.status, 403, `denied effort expected 403, got ${denyEffortResp.status}`);
  assert.equal(denyEffortResp.json?.ok, false);
  assert.equal(denyEffortResp.json?.error?.err_class, "policy_blocked");
  assert.equal(mockModels.requests.length, upstreamCallsBeforeDeny, "denied effort must not hit upstream");

  // Allowed logical alias + effort -> 200 OK with rewritten upstream model (rpm_limit = 2)
  for (let i = 1; i <= 2; i += 1) {
    const okChat = await httpRequest({
      port: cardoPort,
      method: "POST",
      path: "/v1/chat/completions",
      headers: chatHeaders,
      body: JSON.stringify({
        model: "cardo/e2e-fast",
        reasoning_effort: "medium",
        messages: [{ role: "user", content: `req-${i}` }],
      }),
    });
    assert.equal(okChat.status, 200, `chat call ${i} expected 200, got ${okChat.status}: ${okChat.text}`);
    assert.equal(okChat.json?.model, "upstream-fast-v1", "upstream model must be rewritten from alias");
    assert.equal(okChat.json?.choices?.[0]?.message?.content, "echo:upstream-fast-v1:medium");
  }

  // 3rd call within 60s window exceeds rpm_limit=2 -> 429 rate_limited
  const rpmResp = await httpRequest({
    port: cardoPort,
    method: "POST",
    path: "/v1/chat/completions",
    headers: chatHeaders,
    body: JSON.stringify({
      model: "cardo/e2e-fast",
      reasoning_effort: "low",
      messages: [{ role: "user", content: "req-3-rate-limited" }],
    }),
  });
  assert.equal(rpmResp.status, 429, `RPM exceeded expected 429, got ${rpmResp.status}`);
  assert.equal(rpmResp.json?.error?.err_class, "rate_limited");

  // Broken/truncated upstream response body MUST return 502 Bad Gateway (NEVER silent 200)
  const brokenResp = await httpRequest({
    port: cardoPort,
    method: "POST",
    path: "/v1/chat/completions",
    headers: chatHeaders,
    body: JSON.stringify({
      model: "cardo/e2e-broken",
      reasoning_effort: "low",
      messages: [{ role: "user", content: "trigger truncated body" }],
    }),
  });
  assert.equal(
    brokenResp.status,
    502,
    `truncated upstream body MUST return 502 (never silent 200), got ${brokenResp.status}`,
  );
  assert.equal(brokenResp.json?.ok, false);
  assert.equal(brokenResp.json?.error?.err_class, "upstream_error");

  summary.scenarios.s8_v1_models =
    "PASS (/v1/models 401 unauth + 200 list; alias rewrite -> 200 OK; denied effort -> 403; rpm_limit=2 -> 429; truncated upstream body -> 502)";
  console.log(`[PASS] Scenario 8 (v1-models): ${summary.scenarios.s8_v1_models}`);
}

async function scenarioHttpControl(ctx) {
  const { cardoPort, adminHeaders, configParams, tmpDir, cardoEnv, summary } = ctx;
  const jsonAdminHeaders = { ...adminHeaders, "Content-Type": "application/json" };

  // 9a. HTTP POST /api/control/plan -> valid receipt, zero live mutation
  const proposedYaml = buildConfigYaml({
    ...configParams,
    extraPortalService: true,
    extraPortalServiceId: "svc-http-hotswap",
    extraPortalServiceName: "HTTP Hot-Swapped Service",
  });
  const planResp = await httpRequest({
    port: cardoPort,
    method: "POST",
    path: "/api/control/plan",
    headers: jsonAdminHeaders,
    body: JSON.stringify({ yaml: proposedYaml }),
  });
  assert.equal(planResp.status, 200, `POST /api/control/plan expected 200, got ${planResp.status}: ${planResp.text}`);
  assert.equal(planResp.json?.ok, true);
  const planId = planResp.json?.data?.plan_id;
  assert(typeof planId === "string" && planId.startsWith("plan_"), "HTTP plan must return plan_id");
  assert.equal(planResp.json?.data?.diff?.valid, true);

  const hubBefore = await httpRequest({ port: cardoPort, path: "/api/hub", headers: adminHeaders });
  assert(!collectPortalServiceIds(hubBefore.json?.data).includes("svc-http-hotswap"));

  // 9b. HTTP POST /api/control/apply -> live hot-swap visible on /api/hub
  const applyResp = await httpRequest({
    port: cardoPort,
    method: "POST",
    path: "/api/control/apply",
    headers: jsonAdminHeaders,
    body: JSON.stringify({ plan_id: planId }),
  });
  assert.equal(applyResp.status, 200, `POST /api/control/apply expected 200, got ${applyResp.status}: ${applyResp.text}`);
  assert.equal(applyResp.json?.ok, true);
  assert.equal(applyResp.json?.data?.rolled_back_on_error, false);
  ctx.backupCreated = true;

  const hubAfterApply = await httpRequest({ port: cardoPort, path: "/api/hub", headers: adminHeaders });
  assert(
    collectPortalServiceIds(hubAfterApply.json?.data).includes("svc-http-hotswap"),
    "live /api/hub must reflect HTTP apply_plan hot-swap",
  );

  // Batch B2 regression check: recent_plans MUST survive ArcSwap hot-reload!
  const aiConnectResp = await httpRequest({
    port: cardoPort,
    path: "/api/ai-connect",
    headers: adminHeaders,
  });
  assert.equal(aiConnectResp.status, 200);
  const recentPlan = (aiConnectResp.json?.data?.recent_plans ?? []).find((p) => p.plan_id === planId);
  assert(recentPlan, `recent_plans must preserve ${planId} across hot-reload`);
  assert.equal(recentPlan.status, "applied", `expected ${planId} status=applied after hot-reload`);

  // 9c. HTTP POST /api/control/rollback -> live /api/hub reverts cleanly
  const rollbackResp = await httpRequest({
    port: cardoPort,
    method: "POST",
    path: "/api/control/rollback",
    headers: jsonAdminHeaders,
    body: "{}",
  });
  assert.equal(rollbackResp.status, 200, `POST /api/control/rollback expected 200, got ${rollbackResp.status}`);
  assert.equal(rollbackResp.json?.ok, true);

  const hubAfterRollback = await httpRequest({ port: cardoPort, path: "/api/hub", headers: adminHeaders });
  const svcsAfterRollback = collectPortalServiceIds(hubAfterRollback.json?.data);
  assert(svcsAfterRollback.includes("svc-initial"));
  assert(!svcsAfterRollback.includes("svc-http-hotswap"), "rollback must revert svc-http-hotswap");

  // 9d. Isolated daemon with allow_apply=false -> rollback & apply blocked with 403
  const roDir = path.join(tmpDir, "control-ro");
  const roDataDir = path.join(roDir, "data");
  const roBackupsDir = path.join(roDataDir, "backups");
  fs.mkdirSync(roBackupsDir, { recursive: true, mode: 0o700 });
  const roPort = await reserveLoopbackPort();
  const roCfgYaml = buildConfigYaml({
    ...configParams,
    cardoPort: roPort,
    dataDir: roDataDir,
    allowApply: false,
  });
  const roConfigPath = path.join(roDir, "cardo-ro.yaml");
  fs.writeFileSync(roConfigPath, roCfgYaml, { mode: 0o600 });
  // Seed a valid 0600 backup (`snapshot-*.yaml` per list_config_backups) so rollback is blocked by allow_apply=false (403), not missing backup (409)
  fs.writeFileSync(path.join(roBackupsDir, "snapshot-20261203T000000Z-1.yaml"), roCfgYaml, {
    mode: 0o600,
  });

  let roProc = null;
  try {
    roProc = spawn(CARDO_BIN, ["--config", roConfigPath], {
      env: cardoEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    await waitForHealthz(roPort);

    const blockedRollback = await httpRequest({
      port: roPort,
      method: "POST",
      path: "/api/control/rollback",
      headers: jsonAdminHeaders,
      body: "{}",
    });
    assert.equal(
      blockedRollback.status,
      403,
      `allow_apply=false rollback MUST return 403, got ${blockedRollback.status}: ${blockedRollback.text}`,
    );
    assert.equal(blockedRollback.json?.error?.err_class, "policy_blocked");
  } finally {
    await terminateProcess(roProc);
  }

  summary.scenarios.s9_http_control = `PASS (HTTP plan ${planId} -> apply hot-swapped /api/hub -> recent_plans survived hot-reload -> rollback reverted -> allow_apply=false rollback blocked with 403)`;
  console.log(`[PASS] Scenario 9 (http-control): ${summary.scenarios.s9_http_control}`);
}

async function scenarioSelfUpdate(ctx) {
  const { cardoPort, tmpDir, secretsDir, configParams, mockMcp, staticBearer, summary } = ctx;

  const { publicKey: edPub, privateKey: edPriv } = crypto.generateKeyPairSync("ed25519");
  const spkiDer = edPub.export({ type: "spki", format: "der" });
  const pkcs8Der = edPriv.export({ type: "pkcs8", format: "der" });
  const pubkeyHex = spkiDer.subarray(spkiDer.length - 32).toString("hex");
  const seedHex = pkcs8Der.subarray(pkcs8Der.length - 32).toString("hex");

  const updDir = path.join(tmpDir, "self-update-e2e");
  const cardoOutDir = path.join(updDir, "pack-cardo");
  const probeOutDir = path.join(updDir, "pack-probe");
  const combinedDir = path.join(updDir, "release-assets");
  const targetDir = path.join(updDir, "installed");
  fs.mkdirSync(combinedDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });

  const seedFile = path.join(secretsDir, "self-update-ed25519.seed");
  fs.writeFileSync(seedFile, `${seedHex}\n`, { mode: 0o600 });

  const currentVer = execFileSync(CARDO_BIN, ["--version"], { encoding: "utf8" })
    .trim()
    .split(/\s+/)
    .pop();
  const [maj = 0, min = 0, pat = 0] = currentVer.split(".").map((n) => Number.parseInt(n, 10) || 0);
  const nextVer = `${maj}.${min + 1}.${pat}`;

  const padding = "# ".concat("cardo-e2e-padding-".repeat(80), "\n");
  const oldBinSrc = path.join(updDir, "old-payload.sh");
  const newBinSrc = path.join(updDir, "new-payload.sh");
  fs.writeFileSync(oldBinSrc, `#!/bin/sh\n${padding}echo "cardo-synth ${currentVer}"\n`, { mode: 0o755 });
  fs.writeFileSync(newBinSrc, `#!/bin/sh\n${padding}echo "cardo-synth ${nextVer}"\n`, { mode: 0o755 });

  const targetCardoBin = path.join(targetDir, "cardo");
  const targetProbeBin = path.join(targetDir, "cardo-probe");
  fs.copyFileSync(oldBinSrc, targetCardoBin);
  fs.chmodSync(targetCardoBin, 0o755);
  fs.copyFileSync(oldBinSrc, targetProbeBin);
  fs.chmodSync(targetProbeBin, 0o755);

  // Pack signed bsdiff40 delta releases for both cardo and cardo-probe using --merge
  execFileSync(
    CARDO_BIN,
    [
      "pack-release",
      "--component",
      "cardo",
      "--old",
      oldBinSrc,
      "--new",
      newBinSrc,
      "--out",
      combinedDir,
      "--version",
      nextVer,
      "--from-version",
      currentVer,
      "--signing-key-file",
      seedFile,
    ],
    { env: cleanEnv(), encoding: "utf8" },
  );
  execFileSync(
    CARDO_BIN,
    [
      "pack-release",
      "--merge",
      "--component",
      "cardo-probe",
      "--old",
      oldBinSrc,
      "--new",
      newBinSrc,
      "--out",
      combinedDir,
      "--version",
      nextVer,
      "--from-version",
      currentVer,
      "--signing-key-file",
      seedFile,
    ],
    { env: cleanEnv(), encoding: "utf8" },
  );

  const mockGh = createMockGithubReleasesServer({
    repo: "example-org/cardo",
    tagName: `v${nextVer}`,
    assetDir: combinedDir,
  });
  const mockGhPort = await listenServer(mockGh.server);
  mockGh.setPort(mockGhPort);
  const mockApiBase = `http://127.0.0.1:${mockGhPort}`;

  try {
    // 10a. Live SSE IdleGate deferral check: open SSE stream -> active_streams >= 1 -> self-update --apply defers!
    const idleCheckCfgPath = path.join(updDir, "cardo-idle-check.yaml");
    fs.writeFileSync(
      idleCheckCfgPath,
      buildConfigYaml({
        ...configParams,
        updateApiBase: mockApiBase,
        updatePubkeyHex: pubkeyHex,
        updateWindowStart: "00:00",
        updateWindowEnd: "00:00",
        updateMinIdleSecs: 0,
      }),
      { mode: 0o600 },
    );

    mockMcp.state.resetSseGate();
    const sseBody = Buffer.from(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1001,
        method: "tools/call",
        params: { name: "memory_search", arguments: { stream: true } },
      }),
      "utf8",
    );

    let deferredOutcome = null;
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
          assert.equal(res.statusCode, 200);
          let buf = "";
          let tested = false;
          res.on("data", async (chunk) => {
            buf += chunk.toString("utf8");
            if (!tested && buf.includes("sse-open-chunk")) {
              tested = true;
              try {
                const { stdout } = await execFileAsync(
                  CARDO_BIN,
                  [
                    "self-update",
                    "--apply",
                    "--config",
                    idleCheckCfgPath,
                    "--bin-path",
                    targetCardoBin,
                    "--json",
                  ],
                  { env: cleanEnv(), encoding: "utf8", timeout: 15_000 },
                );
                deferredOutcome = JSON.parse(stdout);
              } catch (err) {
                if (mockMcp.state.sseRelease) mockMcp.state.sseRelease();
                reject(err);
                return;
              }
              if (mockMcp.state.sseRelease) mockMcp.state.sseRelease();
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

    assert.equal(deferredOutcome?.status, "deferred", "cardo self-update must defer while SSE stream is active");
    assert(
      (deferredOutcome?.defer_reasons ?? []).some((r) => r.includes("active_streams")),
      `defer_reasons must cite active_streams, got ${JSON.stringify(deferredOutcome?.defer_reasons)}`,
    );
    assert.equal(
      execFileSync(targetCardoBin, ["--version"], { encoding: "utf8" }).trim(),
      `cardo-synth ${currentVer}`,
      "deferred self-update must not mutate target binary",
    );

    // Wait for SSE stream count to return to 0
    for (let i = 0; i < 20; i += 1) {
      const hz = await httpRequest({ port: cardoPort, path: "/healthz" });
      if (hz.json?.data?.active_streams === 0) break;
      await sleep(50);
    }

    // 10b. cardo self-update --check & --apply (delta + Ed25519 + .bak) + --rollback
    const cardoCheck = JSON.parse(
      (
        await execFileAsync(
          CARDO_BIN,
          [
            "self-update",
            "--check",
            "--repo",
            "example-org/cardo",
            "--api-base",
            mockApiBase,
            "--pubkey-hex",
            pubkeyHex,
            "--bin-path",
            targetCardoBin,
            "--force-idle",
            "--json",
          ],
          { env: cleanEnv(), encoding: "utf8", timeout: 15_000 },
        )
      ).stdout,
    );
    assert.equal(cardoCheck.status, "available");
    assert.equal(cardoCheck.target_version, nextVer);
    assert.equal(cardoCheck.transfer_mode, "delta");

    const cardoApply = JSON.parse(
      (
        await execFileAsync(
          CARDO_BIN,
          [
            "self-update",
            "--apply",
            "--repo",
            "example-org/cardo",
            "--api-base",
            mockApiBase,
            "--pubkey-hex",
            pubkeyHex,
            "--bin-path",
            targetCardoBin,
            "--force-idle",
            "--json",
          ],
          { env: cleanEnv(), encoding: "utf8", timeout: 15_000 },
        )
      ).stdout,
    );
    assert.equal(cardoApply.status, "updated");
    assert.equal(cardoApply.to_version, nextVer);
    assert.equal(cardoApply.transfer_mode, "delta");
    assert(fs.existsSync(`${targetCardoBin}.bak`), "cardo self-update must create .bak backup");
    assert.equal(execFileSync(targetCardoBin, ["--version"], { encoding: "utf8" }).trim(), `cardo-synth ${nextVer}`);

    const cardoRollback = JSON.parse(
      (
        await execFileAsync(
          CARDO_BIN,
          ["self-update", "--rollback", "--bin-path", targetCardoBin, "--json"],
          { env: cleanEnv(), encoding: "utf8", timeout: 15_000 },
        )
      ).stdout,
    );
    assert.equal(cardoRollback.status, "rolled_back");
    assert.equal(execFileSync(targetCardoBin, ["--version"], { encoding: "utf8" }).trim(), `cardo-synth ${currentVer}`);

    // 10c. cardo-probe self-update --check & --apply (delta + Ed25519 + .bak)
    const probeCheck = JSON.parse(
      (
        await execFileAsync(
          PROBE_BIN,
          [
            "self-update",
            "--check",
            "--repo",
            "example-org/cardo",
            "--api-base",
            mockApiBase,
            "--pubkey-hex",
            pubkeyHex,
            "--bin-path",
            targetProbeBin,
            "--force-idle",
            "--json",
          ],
          { env: cleanEnv(), encoding: "utf8", timeout: 15_000 },
        )
      ).stdout,
    );
    assert.equal(probeCheck.status, "available");
    assert.equal(probeCheck.target_version, nextVer);
    assert.equal(probeCheck.transfer_mode, "delta");

    const probeApply = JSON.parse(
      (
        await execFileAsync(
          PROBE_BIN,
          [
            "self-update",
            "--apply",
            "--repo",
            "example-org/cardo",
            "--api-base",
            mockApiBase,
            "--pubkey-hex",
            pubkeyHex,
            "--bin-path",
            targetProbeBin,
            "--force-idle",
            "--json",
          ],
          { env: cleanEnv(), encoding: "utf8", timeout: 15_000 },
        )
      ).stdout,
    );
    assert.equal(probeApply.status, "updated");
    assert.equal(probeApply.to_version, nextVer);
    assert.equal(probeApply.transfer_mode, "delta");
    assert(fs.existsSync(`${targetProbeBin}.bak`), "cardo-probe self-update must create .bak backup");
    assert.equal(execFileSync(targetProbeBin, ["--version"], { encoding: "utf8" }).trim(), `cardo-synth ${nextVer}`);

    summary.scenarios.s10_self_update =
      "PASS (SSE active_streams deferred self-update; cardo delta check/apply/bak/rollback verified; cardo-probe delta check/apply/bak verified)";
    console.log(`[PASS] Scenario 10 (self-update): ${summary.scenarios.s10_self_update}`);
  } finally {
    await closeServer(mockGh.server);
  }
}

function extractSetCookie(resp, cookieName) {
  const rawList = resp.headers["set-cookie"];
  const lines = Array.isArray(rawList) ? rawList : rawList ? [rawList] : [];
  for (const line of lines) {
    const m = String(line).match(new RegExp(`^${cookieName}=([^;]+)`));
    if (m) {
      return {
        pair: `${cookieName}=${m[1]}`,
        value: m[1],
        raw: String(line),
        httpOnly: /;\s*httponly\b/i.test(String(line)),
      };
    }
  }
  return null;
}

async function scenarioMultiTenantAccountsSso(ctx) {
  const { tmpDir, probeHmacFile, configParams, mockMcp, summary } = ctx;

  const googleClientId = "e2e-google-client-id";
  const googleClientSecret = "e2e-google-oauth-secret-987654321";
  const githubClientId = "e2e-github-client-id";
  const githubClientSecret = "e2e-github-oauth-secret-987654321";
  const userAPassword = "AliceOwner!Pass2026#UniqueA";
  const userBPassword = "BobMember!Pass2026#UniqueB";

  const mockIdp = createMockOAuthIdpServer({
    googleClientId,
    googleClientSecret,
    githubClientId,
    githubClientSecret,
  });

  const mtDir = path.join(tmpDir, "multi-tenant-e2e");
  const mtDataDir = path.join(mtDir, "data");
  fs.mkdirSync(mtDir, { recursive: true, mode: 0o700 });

  let mtProc = null;
  let mtStderr = "";

  try {
    const idpPort = await listenServer(mockIdp.server);
    const mtPort = await reserveLoopbackPort();

    const mtConfigYaml = `version: 1

server:
  bind_host: "127.0.0.1"
  port: ${mtPort}
  data_dir: "${mtDataDir}"
  max_request_body_bytes: 4194304
  drain_timeout_secs: 5
  pulse_channel_capacity: 512

identity:
  probe_hmac_secret: "file:${probeHmacFile}"
  probe_replay_window_secs: 300
  accounts:
    enabled: true
    require_auth: true
    registration_mode: "open"
    session_ttl_hours: 24
    public_base_url: "http://127.0.0.1:${mtPort}"
    oauth_providers:
      - id: "google"
        kind: "google"
        display_name: "Google"
        client_id: "${googleClientId}"
        client_secret_ref: "env:CARDO_E2E_GOOGLE_SECRET"
        authorize_url: "http://127.0.0.1:${idpPort}/google/authorize"
        token_url: "http://127.0.0.1:${idpPort}/google/token"
        userinfo_url: "http://127.0.0.1:${idpPort}/google/userinfo"
        scopes:
          - "openid"
          - "email"
          - "profile"
      - id: "github"
        kind: "github"
        display_name: "GitHub"
        client_id: "${githubClientId}"
        client_secret_ref: "env:CARDO_E2E_GITHUB_SECRET"
        authorize_url: "http://127.0.0.1:${idpPort}/github/authorize"
        token_url: "http://127.0.0.1:${idpPort}/github/token"
        userinfo_url: "http://127.0.0.1:${idpPort}/github/user"
        scopes:
          - "read:user"
          - "user:email"

mesh:
  node_id: "hub-mt-e2e"
  sample_interval_secs: 60
  probe_stale_after_secs: 120
  tailscale_enabled: false
  mounts:
    - "/"

portal:
  title: "Cardo Multi-Tenant E2E"
  groups:
    - id: "host-global"
      title: "Host Global Services"
      services:
        - id: "svc-host-global-only"
          name: "Host Global Secret Service"
          local_url: "http://127.0.0.1:${mtPort}"

ledger:
  retention_days: 7
  max_query_limit: 500
  accept_probe_logs: true
`;

    const mtConfigPath = path.join(mtDir, "cardo-mt.yaml");
    fs.writeFileSync(mtConfigPath, mtConfigYaml, { mode: 0o600 });

    const mtEnv = cleanEnv({
      CARDO_E2E_GOOGLE_SECRET: googleClientSecret,
      CARDO_E2E_GITHUB_SECRET: githubClientSecret,
    });

    mtProc = spawn(CARDO_BIN, ["--config", mtConfigPath], {
      env: mtEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    mtProc.stderr.on("data", (chunk) => {
      mtStderr += chunk.toString("utf8");
    });
    mtProc.on("exit", (code, sig) => {
      if (code !== null && code !== 0 && !sig) {
        console.error(`[cardo-mt exited unexpectedly] code=${code}\n${mtStderr}`);
      }
    });

    const mtHealth = await waitForHealthz(mtPort);
    assert.equal(mtHealth.modules_healthy, true, "multi-tenant cardo modules must be healthy");

    const jsonHeaders = { "Content-Type": "application/json" };

    // 11.1 Initial unauthenticated session + fail-closed 401 on /api/hub
    const sessInit = await httpRequest({ port: mtPort, path: "/api/auth/session" });
    assert.equal(sessInit.status, 200, `GET /api/auth/session expected 200, got ${sessInit.status}`);
    assert.equal(sessInit.json?.ok, true);
    assert.equal(sessInit.json?.data?.authenticated, false);
    assert.equal(sessInit.json?.data?.auth_required, true);
    assert.equal(sessInit.json?.data?.setup_required, true);
    const providerIds = (sessInit.json?.data?.oauth_providers ?? []).map((p) => p.id);
    assert.deepEqual(providerIds, ["google", "github"], "oauth_providers must expose [google, github]");

    const unauthHub = await httpRequest({ port: mtPort, path: "/api/hub" });
    assert.equal(unauthHub.status, 401, "unauthenticated GET /api/hub must return 401 when require_auth=true");

    // 11.2 Register User A -> superadmin + personal workspace + HttpOnly cardo_session cookie
    const regA = await httpRequest({
      port: mtPort,
      method: "POST",
      path: "/api/auth/register",
      headers: jsonHeaders,
      body: JSON.stringify({
        username: "alice-owner",
        password: userAPassword,
        display_name: "Alice Owner",
        email: "alice-mt@cardo.example",
      }),
    });
    assert.equal(regA.status, 201, `register User A expected 201, got ${regA.status}: ${regA.text}`);
    assert.equal(regA.json?.ok, true);
    assert.equal(regA.json?.data?.authenticated, true);
    assert.equal(regA.json?.data?.setup_required, false);
    assert.equal(regA.json?.data?.user?.is_superadmin, true, "first registered user must be is_superadmin=true");
    assert.equal(regA.json?.data?.active_workspace?.is_personal, true, "User A must receive Personal Workspace");
    const cookieAObj = extractSetCookie(regA, "cardo_session");
    assert(cookieAObj && cookieAObj.value.startsWith("cardo_sid_"), "User A must receive cardo_session=cardo_sid_...");
    assert.equal(cookieAObj.httpOnly, true, "User A cardo_session cookie must be HttpOnly");
    const cookieA = cookieAObj.pair;
    const sidA = cookieAObj.value;
    const wsAId = regA.json.data.active_workspace.id;

    // 11.3 Register User B -> non-superadmin + separate personal workspace
    const regB = await httpRequest({
      port: mtPort,
      method: "POST",
      path: "/api/auth/register",
      headers: jsonHeaders,
      body: JSON.stringify({
        username: "bob-member",
        password: userBPassword,
        display_name: "Bob Member",
        email: "bob-mt@cardo.example",
      }),
    });
    assert.equal(regB.status, 201, `register User B expected 201, got ${regB.status}: ${regB.text}`);
    assert.equal(regB.json?.data?.user?.is_superadmin, false, "second user must be is_superadmin=false");
    assert.equal(regB.json?.data?.active_workspace?.is_personal, true, "User B must receive Personal Workspace");
    const wsBId = regB.json.data.active_workspace.id;
    assert.notEqual(wsBId, wsAId, "User B personal workspace must be separate from User A");
    const cookieBObj = extractSetCookie(regB, "cardo_session");
    assert(cookieBObj && cookieBObj.value.startsWith("cardo_sid_") && cookieBObj.httpOnly);
    const cookieB = cookieBObj.pair;
    const sidB = cookieBObj.value;

    // 11.4 Login valid + invalid (401) + brute-force 429 rate limiting on fresh dummy username
    const loginValid = await httpRequest({
      port: mtPort,
      method: "POST",
      path: "/api/auth/login",
      headers: jsonHeaders,
      body: JSON.stringify({ username: "bob-member", password: userBPassword }),
    });
    assert.equal(loginValid.status, 200, `valid login expected 200, got ${loginValid.status}: ${loginValid.text}`);
    assert.equal(loginValid.json?.data?.authenticated, true);
    const cookieBLogin = extractSetCookie(loginValid, "cardo_session");
    assert(cookieBLogin && cookieBLogin.value.startsWith("cardo_sid_") && cookieBLogin.httpOnly);
    const sidBLogin = cookieBLogin.value;

    const loginInvalid = await httpRequest({
      port: mtPort,
      method: "POST",
      path: "/api/auth/login",
      headers: jsonHeaders,
      body: JSON.stringify({ username: "bob-member", password: "WrongPassword#999" }),
    });
    assert.equal(loginInvalid.status, 401, "invalid password login must return 401");

    const dummyUser = "brute-dummy-e2e-user";
    let hit429 = false;
    let retryAfterHeader = null;
    for (let attempt = 1; attempt <= 8; attempt += 1) {
      const bfResp = await httpRequest({
        port: mtPort,
        method: "POST",
        path: "/api/auth/login",
        headers: jsonHeaders,
        body: JSON.stringify({ username: dummyUser, password: `wrong-attempt-${attempt}` }),
      });
      if (bfResp.status === 429) {
        hit429 = true;
        retryAfterHeader = bfResp.headers["retry-after"] ?? null;
        assert.equal(bfResp.json?.error?.err_class, "rate_limited");
        break;
      }
      assert.equal(bfResp.status, 401, `brute-force pre-limit attempt ${attempt} expected 401, got ${bfResp.status}`);
    }
    assert(hit429, "brute-force login attempts on dummy username must trigger HTTP 429 rate limiting");
    assert(retryAfterHeader, "HTTP 429 login response must include Retry-After header");

    // 11.5 End-to-end Google OAuth + GitHub OAuth (with /user/emails fallback) + tampered state CSRF guard
    const googleStart = await httpRequest({
      port: mtPort,
      path: "/api/auth/oauth/google/start",
    });
    assert.equal(googleStart.status, 302, `Google OAuth start expected 302, got ${googleStart.status}`);
    const gStateCookie = extractSetCookie(googleStart, "cardo_oauth_state");
    assert(gStateCookie && gStateCookie.httpOnly, "Google start must set HttpOnly cardo_oauth_state cookie");
    const gLoc = new URL(String(googleStart.headers["location"] ?? ""));
    const gState = gLoc.searchParams.get("state");
    const gChallenge = gLoc.searchParams.get("code_challenge");
    assert(gState, "Google authorize redirect must include state");
    assert.equal(gLoc.searchParams.get("code_challenge_method"), "S256");
    assert(gChallenge, "Google authorize redirect must include PKCE code_challenge");
    mockIdp.state.setExpectedChallenge("google", gChallenge);

    // Tampered query state & tampered cookie state MUST be rejected (400/403)
    const gTamperedQuery = await httpRequest({
      port: mtPort,
      path: `/api/auth/oauth/google/callback?code=mock-google-code-01&state=${encodeURIComponent(`${gState}-tampered`)}`,
      headers: { Cookie: gStateCookie.pair },
    });
    assert(
      gTamperedQuery.status === 400 || gTamperedQuery.status === 403,
      `tampered OAuth query state must return 400/403, got ${gTamperedQuery.status}`,
    );

    const gTamperedCookie = await httpRequest({
      port: mtPort,
      path: `/api/auth/oauth/google/callback?code=mock-google-code-01&state=${encodeURIComponent(gState)}`,
      headers: { Cookie: "cardo_oauth_state=forged-csrf-state" },
    });
    assert(
      gTamperedCookie.status === 400 || gTamperedCookie.status === 403,
      `tampered OAuth cookie state must return 400/403, got ${gTamperedCookie.status}`,
    );

    // Valid Google callback -> 302 / + HttpOnly cardo_session
    const googleCb = await httpRequest({
      port: mtPort,
      path: `/api/auth/oauth/google/callback?code=mock-google-code-01&state=${encodeURIComponent(gState)}`,
      headers: { Cookie: gStateCookie.pair },
    });
    assert.equal(googleCb.status, 302, `Google callback expected 302, got ${googleCb.status}: ${googleCb.text}`);
    assert.equal(googleCb.headers["location"], "/", "Google callback must redirect to /");
    const gSessionCookie = extractSetCookie(googleCb, "cardo_session");
    assert(gSessionCookie && gSessionCookie.value.startsWith("cardo_sid_") && gSessionCookie.httpOnly);
    const googleSid = gSessionCookie.value;
    assert.equal(mockIdp.state.pkceVerified.google, true, "Google token exchange must verify PKCE S256 verifier");

    const googleSess = await httpRequest({
      port: mtPort,
      path: "/api/auth/session",
      headers: { Cookie: gSessionCookie.pair },
    });
    assert.equal(googleSess.status, 200);
    assert.equal(googleSess.json?.data?.authenticated, true);
    assert.equal(googleSess.json?.data?.user?.email, "google-sso@cardo.example");
    assert(googleSess.json?.data?.user?.providers?.includes("google"));
    assert.equal(googleSess.json?.data?.active_workspace?.is_personal, true);

    // Replay of consumed Google state MUST fail
    const gReplay = await httpRequest({
      port: mtPort,
      path: `/api/auth/oauth/google/callback?code=mock-google-code-01&state=${encodeURIComponent(gState)}`,
      headers: { Cookie: gStateCookie.pair },
    });
    assert(gReplay.status === 400 || gReplay.status === 403, "replayed OAuth state must fail with 400/403");

    // GitHub OAuth (with /user/emails fallback when public profile email is null)
    const ghStart = await httpRequest({
      port: mtPort,
      path: "/api/auth/oauth/github/start",
    });
    assert.equal(ghStart.status, 302, `GitHub OAuth start expected 302, got ${ghStart.status}`);
    const ghStateCookie = extractSetCookie(ghStart, "cardo_oauth_state");
    assert(ghStateCookie && ghStateCookie.httpOnly, "GitHub start must set HttpOnly cardo_oauth_state cookie");
    const ghLoc = new URL(String(ghStart.headers["location"] ?? ""));
    const ghState = ghLoc.searchParams.get("state");
    const ghChallenge = ghLoc.searchParams.get("code_challenge");
    assert(ghState && ghChallenge);
    mockIdp.state.setExpectedChallenge("github", ghChallenge);

    const ghTampered = await httpRequest({
      port: mtPort,
      path: `/api/auth/oauth/github/callback?code=mock-github-code-02&state=tampered-gh-state`,
      headers: { Cookie: ghStateCookie.pair },
    });
    assert(ghTampered.status === 400 || ghTampered.status === 403, "tampered GitHub OAuth state must return 400/403");

    const ghCb = await httpRequest({
      port: mtPort,
      path: `/api/auth/oauth/github/callback?code=mock-github-code-02&state=${encodeURIComponent(ghState)}`,
      headers: { Cookie: ghStateCookie.pair },
    });
    assert.equal(ghCb.status, 302, `GitHub callback expected 302, got ${ghCb.status}: ${ghCb.text}`);
    assert.equal(ghCb.headers["location"], "/", "GitHub callback must redirect to /");
    const ghSessionCookie = extractSetCookie(ghCb, "cardo_session");
    assert(ghSessionCookie && ghSessionCookie.value.startsWith("cardo_sid_") && ghSessionCookie.httpOnly);
    const githubSid = ghSessionCookie.value;
    assert.equal(mockIdp.state.pkceVerified.github, true, "GitHub token exchange must verify PKCE S256 verifier");
    assert(mockIdp.state.githubEmailsCalls >= 1, "GitHub OAuth must invoke /user/emails fallback when profile email is null");

    const ghSess = await httpRequest({
      port: mtPort,
      path: "/api/auth/session",
      headers: { Cookie: ghSessionCookie.pair },
    });
    assert.equal(ghSess.status, 200);
    assert.equal(ghSess.json?.data?.authenticated, true);
    assert.equal(ghSess.json?.data?.user?.username, "gh-e2e-dev");
    assert.equal(ghSess.json?.data?.user?.email, "gh-primary@cardo.example");
    assert(ghSess.json?.data?.user?.providers?.includes("github"));
    assert.equal(ghSess.json?.data?.active_workspace?.is_personal, true);

    // 11.6 User A creates Team Workspace `team-alpha`, generates viewer invite; User B joins
    const createTeam = await httpRequest({
      port: mtPort,
      method: "POST",
      path: "/api/workspaces",
      headers: { ...jsonHeaders, Cookie: cookieA },
      body: JSON.stringify({ name: "Team Alpha", slug: "team-alpha" }),
    });
    assert.equal(createTeam.status, 201, `create team-alpha expected 201, got ${createTeam.status}: ${createTeam.text}`);
    const teamWsId = createTeam.json?.data?.id;
    assert.equal(createTeam.json?.data?.slug, "team-alpha");
    assert.equal(createTeam.json?.data?.is_personal, false);

    const createInvite = await httpRequest({
      port: mtPort,
      method: "POST",
      path: `/api/workspaces/${teamWsId}/invites`,
      headers: { ...jsonHeaders, Cookie: cookieA },
      body: JSON.stringify({ role: "viewer", max_uses: 2, expires_in_hours: 24 }),
    });
    assert.equal(createInvite.status, 201, `create viewer invite expected 201, got ${createInvite.status}`);
    const inviteCode = createInvite.json?.data?.code;
    assert(typeof inviteCode === "string" && inviteCode.startsWith("cardo_inv_"), "invite code must start with cardo_inv_");

    const joinTeam = await httpRequest({
      port: mtPort,
      method: "POST",
      path: "/api/workspaces/join",
      headers: { ...jsonHeaders, Cookie: cookieB },
      body: JSON.stringify({ code: inviteCode }),
    });
    assert.equal(joinTeam.status, 200, `User B join team-alpha expected 200, got ${joinTeam.status}: ${joinTeam.text}`);
    assert.equal(joinTeam.json?.data?.id, teamWsId);
    assert.equal(joinTeam.json?.data?.role, "viewer");

    // 11.7 RBAC: User B (viewer) gets 403 on PUT /resources and POST /invites
    const viewerPutRes = await httpRequest({
      port: mtPort,
      method: "PUT",
      path: `/api/workspaces/${teamWsId}/resources`,
      headers: { ...jsonHeaders, Cookie: cookieB },
      body: JSON.stringify({
        portal_groups: [],
        ai_upstreams: [],
        mcp_profiles: [],
        model_contracts: [],
        nodes: [],
        ingress_routes: [],
      }),
    });
    assert.equal(viewerPutRes.status, 403, `viewer PUT /resources must return 403, got ${viewerPutRes.status}`);

    const viewerPostInv = await httpRequest({
      port: mtPort,
      method: "POST",
      path: `/api/workspaces/${teamWsId}/invites`,
      headers: { ...jsonHeaders, Cookie: cookieB },
      body: JSON.stringify({ role: "member", max_uses: 1 }),
    });
    assert.equal(viewerPostInv.status, 403, `viewer POST /invites must return 403, got ${viewerPostInv.status}`);

    // 11.8 User A configures isolated Portal service + read-only MCP profile (`allow_tools: ["memory_search"]`) & mints PAT
    const alphaResources = {
      portal_groups: [
        {
          id: "alpha-ops",
          title: "Alpha Operations",
          services: [
            {
              id: "svc-alpha-portal",
              name: "Team Alpha Portal",
              local_url: "http://127.0.0.1:19101",
            },
          ],
        },
      ],
      ai_upstreams: [
        {
          id: "alpha-nmem",
          kind: "mcp_upstream",
          url: `http://127.0.0.1:${configParams.mockMcpPort}/mcp`,
          auth_mode: "strip",
          disable_keepalive: true,
          timeout_secs: 15,
        },
      ],
      mcp_profiles: [
        {
          id: "alpha-ro",
          path: "/mcp/alpha-ro",
          upstream_id: "alpha-nmem",
          auth_scheme: "static_bearer",
          read_only: true,
          allow_tools: ["memory_search"],
          deny_tools: ["memory_delete"],
          strip_headers: ["x-nmem-space-protocol"],
          inject_headers: {},
          max_response_bytes: 262144,
          rate_limit_rpm: 120,
          resource_name: "Team Alpha MCP (Read-Only)",
          scopes: ["mcp:read"],
        },
      ],
      model_contracts: [],
      nodes: [],
      ingress_routes: [],
    };
    const putAlphaRes = await httpRequest({
      port: mtPort,
      method: "PUT",
      path: `/api/workspaces/${teamWsId}/resources`,
      headers: { ...jsonHeaders, Cookie: cookieA },
      body: JSON.stringify(alphaResources),
    });
    assert.equal(putAlphaRes.status, 200, `User A PUT team-alpha resources expected 200, got ${putAlphaRes.status}: ${putAlphaRes.text}`);

    const mintPat = await httpRequest({
      port: mtPort,
      method: "POST",
      path: `/api/workspaces/${teamWsId}/tokens`,
      headers: { ...jsonHeaders, Cookie: cookieA },
      body: JSON.stringify({
        name: "Alpha MCP Runner PAT",
        scopes: ["mcp:read"],
        expires_in_days: 30,
      }),
    });
    assert.equal(mintPat.status, 201, `mint PAT expected 201, got ${mintPat.status}: ${mintPat.text}`);
    const patId = mintPat.json?.data?.token?.id;
    const patSecret = mintPat.json?.data?.secret;
    assert(typeof patId === "string" && patId.length > 0);
    assert(typeof patSecret === "string" && patSecret.startsWith("cardo_pat_"), "PAT must start with cardo_pat_");

    // 11.9 Hard cross-tenant isolation: User B on Personal Workspace sees 0 of Team Alpha's Portal/MCP/Logs/Tokens;
    //      passing X-Cardo-Workspace: <User A personal ws> as User B returns 403!
    const hubB = await httpRequest({
      port: mtPort,
      path: "/api/hub",
      headers: { Cookie: cookieB },
    });
    assert.equal(hubB.status, 200);
    assert(!hubB.text.includes("svc-alpha-portal"), "User B personal /api/hub must not see Team Alpha portal service");
    assert(!hubB.text.includes("Host Global Secret Service"), "User B personal /api/hub must not see host global portal");

    const aiB = await httpRequest({
      port: mtPort,
      path: "/api/ai-connect",
      headers: { Cookie: cookieB },
    });
    assert.equal(aiB.status, 200);
    assert(!aiB.text.includes("alpha-ro"), "User B personal /api/ai-connect must not see Team Alpha MCP profile");

    const tokensB = await httpRequest({
      port: mtPort,
      path: `/api/workspaces/${wsBId}/tokens`,
      headers: { Cookie: cookieB },
    });
    assert.equal(tokensB.status, 200);
    assert.equal((tokensB.json?.data ?? []).length, 0, "User B personal workspace must have 0 tokens");

    for (const isolatedPath of ["/api/hub", "/api/ai-connect", "/api/logs", "/api/diagnostics/export"]) {
      const crossWs = await httpRequest({
        port: mtPort,
        path: isolatedPath,
        headers: {
          Cookie: cookieB,
          "X-Cardo-Workspace": wsAId,
        },
      });
      assert.equal(
        crossWs.status,
        403,
        `User B passing X-Cardo-Workspace=<User A personal ws> on ${isolatedPath} must return 403, got ${crossWs.status}`,
      );
    }

    // 11.10 Live Yang workspace data plane: /w/team-alpha/mcp/alpha-ro
    const patHeaders = {
      Authorization: `Bearer ${patSecret}`,
      "Content-Type": "application/json",
    };
    const alphaToolsList = await httpRequest({
      port: mtPort,
      method: "POST",
      path: "/w/team-alpha/mcp/alpha-ro",
      headers: patHeaders,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1101, method: "tools/list", params: {} }),
    });
    assert.equal(alphaToolsList.status, 200, `PAT tools/list expected 200, got ${alphaToolsList.status}: ${alphaToolsList.text}`);
    const alphaToolNames = (alphaToolsList.json?.result?.tools ?? []).map((t) => t.name);
    assert.deepEqual(alphaToolNames, ["memory_search"], "Team Alpha tools/list must be pruned strictly to ['memory_search']");

    const upstreamCallsBeforeWrite = mockMcp.state.totalCalls;
    const alphaWriteBlocked = await httpRequest({
      port: mtPort,
      method: "POST",
      path: "/w/team-alpha/mcp/alpha-ro",
      headers: patHeaders,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1102,
        method: "tools/call",
        params: { name: "memory_delete", arguments: { id: "x1" } },
      }),
    });
    assert.equal(alphaWriteBlocked.status, 403, `write tool on /w/team-alpha/mcp/alpha-ro must return 403, got ${alphaWriteBlocked.status}`);
    assert.equal(mockMcp.state.totalCalls, upstreamCallsBeforeWrite, "blocked write tool must not reach upstream");

    const alphaReadOk = await httpRequest({
      port: mtPort,
      method: "POST",
      path: "/w/team-alpha/mcp/alpha-ro",
      headers: patHeaders,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1103,
        method: "tools/call",
        params: { name: "memory_search", arguments: { query: "tenant-alpha-check" } },
      }),
    });
    assert.equal(alphaReadOk.status, 200, `read tool on /w/team-alpha/mcp/alpha-ro expected 200, got ${alphaReadOk.status}`);

    // Wait briefly for async Yin pulse batch persistence and verify workspace-scoped log isolation
    let alphaLogsResp = null;
    let foundAlphaPulse = false;
    for (let i = 0; i < 20; i += 1) {
      alphaLogsResp = await httpRequest({
        port: mtPort,
        path: "/api/logs?limit=100",
        headers: { Cookie: cookieA, "X-Cardo-Workspace": teamWsId },
      });
      const entries = alphaLogsResp.json?.data?.entries ?? [];
      if (entries.some((e) => e.source === "ai_pipe:alpha-ro")) {
        foundAlphaPulse = true;
        break;
      }
      await sleep(75);
    }
    assert(foundAlphaPulse, "Team Alpha /api/logs must contain ai_pipe:alpha-ro workspace pulse");

    const logsBPersonal = await httpRequest({
      port: mtPort,
      path: "/api/logs?limit=100",
      headers: { Cookie: cookieB },
    });
    assert.equal(logsBPersonal.status, 200);
    assert(
      (logsBPersonal.json?.data?.entries ?? []).every((e) => e.source !== "ai_pipe:alpha-ro"),
      "Team Alpha proxy pulses must be invisible to User B personal workspace",
    );

    // Revoking PAT immediately yields 401 on Yang proxy (lock-free ArcSwap)
    const revokePat = await httpRequest({
      port: mtPort,
      method: "DELETE",
      path: `/api/workspaces/${teamWsId}/tokens/${patId}`,
      headers: { Cookie: cookieA },
    });
    assert.equal(revokePat.status, 200, `revoke PAT expected 200, got ${revokePat.status}`);

    const afterRevoke = await httpRequest({
      port: mtPort,
      method: "POST",
      path: "/w/team-alpha/mcp/alpha-ro",
      headers: patHeaders,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1104, method: "tools/list", params: {} }),
    });
    assert.equal(afterRevoke.status, 401, `revoked PAT must immediately yield 401, got ${afterRevoke.status}`);

    // 11.11 Zero secret leakage in cardo.db (+ WAL), /api/logs, and /api/diagnostics/export
    const diagTeam = await httpRequest({
      port: mtPort,
      path: "/api/diagnostics/export",
      headers: { Cookie: cookieA, "X-Cardo-Workspace": teamWsId },
    });
    assert.equal(diagTeam.status, 200, `/api/diagnostics/export expected 200, got ${diagTeam.status}`);
    const diagPersonalA = await httpRequest({
      port: mtPort,
      path: "/api/diagnostics/export",
      headers: { Cookie: cookieA },
    });
    assert.equal(diagPersonalA.status, 200);
    const logsPersonalA = await httpRequest({
      port: mtPort,
      path: "/api/logs?limit=200",
      headers: { Cookie: cookieA },
    });
    assert.equal(logsPersonalA.status, 200);

    const dbBytes = fs.readFileSync(path.join(mtDataDir, "cardo.db")).toString("latin1");
    const walPath = path.join(mtDataDir, "cardo.db-wal");
    const walBytes = fs.existsSync(walPath) ? fs.readFileSync(walPath).toString("latin1") : "";
    const storageDump = dbBytes + walBytes;

    const mtForbiddenSecrets = [
      userAPassword,
      userBPassword,
      patSecret,
      patSecret.slice(14),
      sidA,
      sidB,
      sidBLogin,
      googleSid,
      githubSid,
      "cardo_sid_",
      inviteCode,
      inviteCode.slice(14),
      googleClientSecret,
      githubClientSecret,
    ];

    for (const secret of mtForbiddenSecrets) {
      assert(!storageDump.includes(secret), "SECRET LEAK detected in multi-tenant cardo.db / WAL");
      assert(!alphaLogsResp.text.includes(secret), "SECRET LEAK detected in Team Alpha /api/logs");
      assert(!logsPersonalA.text.includes(secret), "SECRET LEAK detected in Personal /api/logs");
      assert(!diagTeam.text.includes(secret), "SECRET LEAK detected in Team Alpha /api/diagnostics/export");
      assert(!diagPersonalA.text.includes(secret), "SECRET LEAK detected in Personal /api/diagnostics/export");
    }

    summary.scenarios.s11_multi_tenant_accounts_sso =
      "PASS (auth_required+401; User A superadmin + User B; login 200/401/429; Google & GitHub OAuth PKCE+/user/emails+CSRF 400; team-alpha invite+join+viewer RBAC 403; cross-tenant 403; PAT /w/team-alpha/mcp prune/403/200/pulse-isolation+instant revoke 401; 0 DB/logs/diag secret leaks)";
    console.log(
      `[PASS] Scenario 11 (multi-tenant-accounts-sso): ${summary.scenarios.s11_multi_tenant_accounts_sso}`,
    );
  } finally {
    await terminateProcess(mtProc);
    await closeServer(mockIdp.server);
  }
}

export const SCENARIOS = [
  {
    id: "mcp-pruning",
    title: "Virtual MCP tool pruning & write blocking",
    run: scenarioMcpPruning,
  },
  {
    id: "header-sanitization",
    title: "Bad-header stripping & header injection",
    run: scenarioHeaderSanitization,
  },
  {
    id: "oauth21-amp-jwt",
    title: "OAuth 2.1 + PKCE + refresh replay + Amp RS256 JWKS + dual 401",
    run: scenarioOauth21AndAmpJwt,
  },
  {
    id: "probe-hmac",
    title: "Edge probe HMAC-SHA256 + redacted SQLite logs (incl. source=probe) + live RSS",
    run: scenarioProbeHmac,
  },
  {
    id: "control-mcp",
    title: "Cardo MCP /cardo/mcp 3-tier guardrails + hot-swap + rollback",
    run: scenarioControlMcp,
  },
  {
    id: "ed25519-sse-perms",
    title: "Module Ed25519 verify + pack-release + live SSE active_streams + 0700/0600 perms",
    run: scenarioEd25519SsePerms,
  },
  {
    id: "ui-and-scan",
    title: "Embedded UI + 7/7 UI APIs + zero-dup diagnostics + shared static scan",
    run: scenarioUiAndScan,
  },
  {
    id: "v1-models",
    title: "/v1/models & /v1/chat/completions alias routing, effort 403, RPM 429, truncated upstream 502",
    run: scenarioV1Models,
  },
  {
    id: "http-control",
    title: "HTTP /api/control/{plan,apply,rollback}, recent_plans survival & allow_apply=false 403",
    run: scenarioHttpControl,
  },
  {
    id: "self-update",
    title: "Signed Ed25519 delta self-update (cardo & cardo-probe) + live SSE IdleGate deferral + .bak rollback",
    run: scenarioSelfUpdate,
  },
  {
    id: "multi-tenant-accounts-sso",
    title: "Multi-tenant accounts, Google/GitHub SSO, Workspaces/RBAC, PAT Yang proxy & instant revoke, zero secret leak",
    run: scenarioMultiTenantAccountsSso,
  },
];
