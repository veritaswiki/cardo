/**
 * Ephemeral loopback mock servers for Cardo offline E2E verification:
 * - Mock MCP upstream (16 tools + SSE pause/release gate)
 * - Mock RS256 JWKS server (Amp JWT verification)
 * - Mock `/v1/*` model upstream (alias echo + truncated-body socket drop)
 * - Mock GitHub Releases API + asset server (signed `self-update` verification)
 * - Mock external OAuth IdP server (Google OIDC + GitHub with `/user/emails` fallback)
 */

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";

export function createMockMcpUpstream() {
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

export function createMockJwksServer() {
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

export function createMockModelUpstream() {
  const requests = [];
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
      requests.push({
        method: req.method,
        url: req.url,
        headers: { ...req.headers },
        body,
      });

      if (body?.model === "upstream-broken-body") {
        // Advertise 512 bytes, write truncated fragment, then abruptly reset socket.
        const sock = res.socket;
        if (sock) {
          sock.write(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 512\r\nConnection: close\r\n\r\n{\"partial\":",
          );
          sock.destroy();
          return;
        }
      }

      const payload = JSON.stringify({
        id: "chatcmpl-e2e-01",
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
      });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(payload);
    });
  });

  return { server, requests };
}

export function createMockGithubReleasesServer({ repo, tagName, assetDir }) {
  let boundPort = 0;

  const server = http.createServer((req, res) => {
    const parsed = new URL(req.url ?? "/", "http://127.0.0.1");
    if (parsed.pathname === `/repos/${repo}/releases`) {
      const files = fs
        .readdirSync(assetDir)
        .filter((f) => fs.statSync(path.join(assetDir, f)).isFile())
        .sort();
      const assets = files.map((name) => ({
        name,
        browser_download_url: `http://127.0.0.1:${boundPort}/assets/${encodeURIComponent(name)}`,
        size: fs.statSync(path.join(assetDir, name)).size,
      }));
      const releases = [
        {
          tag_name: tagName,
          draft: false,
          prerelease: false,
          assets,
        },
      ];
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(releases));
      return;
    }

    if (parsed.pathname.startsWith("/assets/")) {
      const assetName = decodeURIComponent(parsed.pathname.slice("/assets/".length));
      if (assetName.includes("/") || assetName.includes("..")) {
        res.writeHead(400);
        res.end("bad asset name");
        return;
      }
      const fullPath = path.join(assetDir, assetName);
      if (!fs.existsSync(fullPath)) {
        res.writeHead(404);
        res.end("asset not found");
        return;
      }
      const bytes = fs.readFileSync(fullPath);
      res.writeHead(200, {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(bytes.length),
      });
      res.end(bytes);
      return;
    }

    res.writeHead(404);
    res.end("not found");
  });

  return {
    server,
    setPort(port) {
      boundPort = port;
    },
  };
}

export function createMockOAuthIdpServer({
  googleClientId = "e2e-google-cid",
  googleClientSecret = "e2e-google-csecret-001",
  githubClientId = "e2e-github-cid",
  githubClientSecret = "e2e-github-csecret-001",
} = {}) {
  const googleAccessToken = "mock-google-at-e2e-001";
  const githubAccessToken = "mock-github-at-e2e-002";

  const state = {
    expectedChallenges: {
      google: null,
      github: null,
    },
    googleTokenCalls: 0,
    googleUserinfoCalls: 0,
    githubTokenCalls: 0,
    githubUserCalls: 0,
    githubEmailsCalls: 0,
    pkceVerified: {
      google: false,
      github: false,
    },
    setExpectedChallenge(provider, challenge) {
      this.expectedChallenges[provider] = challenge;
    },
  };

  const pkceS256 = (verifier) =>
    crypto
      .createHash("sha256")
      .update(verifier, "utf8")
      .digest("base64")
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");

  const server = http.createServer((req, res) => {
    const parsed = new URL(req.url ?? "/", "http://127.0.0.1");
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const authHeader = String(req.headers["authorization"] ?? "");

      if (req.method === "POST" && parsed.pathname === "/google/token") {
        state.googleTokenCalls += 1;
        const params = new URLSearchParams(rawBody);
        const expectedChal = state.expectedChallenges.google;
        const verifier = params.get("code_verifier") ?? "";
        if (
          params.get("grant_type") !== "authorization_code" ||
          params.get("client_id") !== googleClientId ||
          params.get("client_secret") !== googleClientSecret ||
          !params.get("code") ||
          !expectedChal ||
          pkceS256(verifier) !== expectedChal
        ) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "invalid_grant" }));
          return;
        }
        state.pkceVerified.google = true;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            access_token: googleAccessToken,
            token_type: "Bearer",
          }),
        );
        return;
      }

      if (req.method === "GET" && parsed.pathname === "/google/userinfo") {
        state.googleUserinfoCalls += 1;
        if (authHeader !== `Bearer ${googleAccessToken}`) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "invalid_token" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            sub: "google-e2e-sub-001",
            email: "google-sso@cardo.example",
            email_verified: true,
            name: "Google E2E Pilot",
            picture: "https://cdn.cardo.example/avatars/google-pilot.png",
          }),
        );
        return;
      }

      if (req.method === "POST" && parsed.pathname === "/github/token") {
        state.githubTokenCalls += 1;
        const params = new URLSearchParams(rawBody);
        const expectedChal = state.expectedChallenges.github;
        const verifier = params.get("code_verifier") ?? "";
        if (
          params.get("grant_type") !== "authorization_code" ||
          params.get("client_id") !== githubClientId ||
          params.get("client_secret") !== githubClientSecret ||
          !params.get("code") ||
          !expectedChal ||
          pkceS256(verifier) !== expectedChal
        ) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "bad_verification_code" }));
          return;
        }
        state.pkceVerified.github = true;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            access_token: githubAccessToken,
            token_type: "bearer",
          }),
        );
        return;
      }

      if (req.method === "GET" && parsed.pathname === "/github/user") {
        state.githubUserCalls += 1;
        if (authHeader !== `Bearer ${githubAccessToken}`) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ message: "Bad credentials" }));
          return;
        }
        // Public email intentionally null to exercise `/user/emails` fallback
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            id: 901234,
            login: "gh-e2e-dev",
            name: "GitHub E2E Dev",
            email: null,
            avatar_url: "https://avatars.cardo.example/u/901234",
          }),
        );
        return;
      }

      if (req.method === "GET" && parsed.pathname === "/github/user/emails") {
        state.githubEmailsCalls += 1;
        if (authHeader !== `Bearer ${githubAccessToken}`) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ message: "Bad credentials" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify([
            {
              email: "gh-secondary@cardo.example",
              primary: false,
              verified: true,
            },
            {
              email: "gh-primary@cardo.example",
              primary: true,
              verified: true,
            },
          ]),
        );
        return;
      }

      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "not_found" }));
    });
  });

  return { server, state };
}
