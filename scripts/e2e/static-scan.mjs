/**
 * Shared zero-dependency static governance & zero-leak scanner (SSOT).
 * Reused by both `scripts/check-governance.mjs` and `scripts/verify-e2e.mjs`.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const BANNED_DOMAIN = ["norma", "wiki"].join(".");
const BANNED_CDN_PATTERNS = [
  ["https://", "fonts."].join(""),
  ["cdn.", "jsdelivr"].join(""),
  ["unpkg", ".com"].join(""),
  ["cdnjs", "."].join(""),
];

const RAW_SECRET_RE = new RegExp(
  [
    ["\\bsk-", "[A-Za-z0-9]{16,}\\b"].join(""),
    ["\\bghp_", "[A-Za-z0-9]{20,}\\b"].join(""),
    ["\\bgho_", "[A-Za-z0-9]{20,}\\b"].join(""),
    ["\\bgithub_pat_", "[A-Za-z0-9_]{20,}\\b"].join(""),
    ["\\bAIza", "[0-9A-Za-z_-]{20,}\\b"].join(""),
  ].join("|"),
);

const PEM_PRIVATE_KEY_BLOCK_RE = new RegExp(
  ["-----BEGIN ", "[A-Z ]*", "PRIVATE KEY-----[\\r\\n]+[A-Za-z0-9+/=]{24,}"].join(""),
);

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;
const IPV4_RE = /(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])/g;
const FORBIDDEN_TRANSITION_RE = /transition(?:-property)?\s*:[^;{}]*(?<![-\w])all(?![-\w])/i;

const ALLOWED_EMAIL_DOMAINS = new Set([
  "example.com",
  "example.org",
  "example.net",
  "cardo.example",
  "localhost",
]);

const SKIP_BINARY_EXTS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
  ".wasm",
  ".db",
  ".sqlite",
  ".delta",
  ".gz",
  ".tar",
  ".zip",
  ".apk",
  ".aab",
  ".jar",
  ".jks",
  ".keystore",
  ".p12",
  ".pfx",
  ".so",
]);

const LOCKFILES = new Set(["Cargo.lock", "web/package-lock.json"]);

export function walkFiles(dir) {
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
  return out.sort();
}

function listRepoFiles(rootDir) {
  try {
    const raw = execFileSync(
      "git",
      ["ls-files", "--cached", "--others", "--exclude-standard", "-z"],
      { cwd: rootDir, encoding: "utf8" },
    );
    return raw
      .split("\0")
      .map((s) => s.trim())
      .filter(Boolean)
      .sort();
  } catch {
    const ignoreDirs = new Set([".git", "target", "node_modules", ".work"]);
    const collected = [];
    const walk = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.isDirectory()) {
          if (ignoreDirs.has(entry.name)) continue;
          walk(path.join(dir, entry.name));
        } else if (entry.isFile()) {
          const rel = path.relative(rootDir, path.join(dir, entry.name));
          if (!rel.startsWith("web/dist/")) {
            collected.push(rel);
          }
        }
      }
    };
    walk(rootDir);
    return collected.sort();
  }
}

function isProbablyBinary(buf, relPath) {
  if (SKIP_BINARY_EXTS.has(path.extname(relPath).toLowerCase())) return true;
  const probeLen = Math.min(buf.length, 4096);
  for (let i = 0; i < probeLen; i += 1) {
    if (buf[i] === 0) return true;
  }
  return false;
}

/**
 * Generic IPv4 guard: allows loopback (127.0.0.0/8), unspecified (0.0.0.0),
 * RFC 1918 private ranges, RFC 6598 test range (100.64.0.0/16 per AGENTS.md),
 * RFC 5737 documentation/test nets, and well-known public DNS test fixtures
 * (8.8.8.8 / 1.1.1.1). Flags all arbitrary public IPs and non-test Tailnet
 * addresses (100.65..127.x.x).
 */
export function isAllowedIpLiteral(ip) {
  const parts = ip.split(".").map((n) => Number.parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true; // Not a valid IPv4 address (e.g. version/OID)
  }
  const [a, b, c] = parts;
  if (ip === "0.0.0.0" || ip === "255.255.255.255") return true;
  if (ip === "8.8.8.8" || ip === "1.1.1.1") return true;
  // Loopback 127.0.0.0/8
  if (a === 127) return true;
  // RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  // RFC 6598 safe test subnet 100.64.0.0/16 (flags real Tailnet 100.65..127.x.x)
  if (a === 100 && b === 64) return true;
  // RFC 5737 documentation/test nets: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  return false;
}

function parseExtraBlocklist() {
  const raw = process.env.CARDO_SCAN_EXTRA_BLOCKLIST ?? "";
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function stripCssComments(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, "");
}

function checkWebDistFreshness(rootDir) {
  const webRoot = path.join(rootDir, "web");
  const distDir = path.join(webRoot, "dist");
  const distIndex = path.join(distDir, "index.html");
  const distFiles = walkFiles(distDir);

  if (!fs.existsSync(distIndex) || distFiles.length < 3) {
    return {
      distPresent: false,
      distFresh: false,
      distFiles,
      reason: "web/dist is missing or incomplete (run `cd web && npm run build`)",
    };
  }

  const distMtime = fs.statSync(distIndex).mtimeMs;
  const sourceFiles = [
    path.join(webRoot, "index.html"),
    ...walkFiles(path.join(webRoot, "src")),
  ].filter((f) => fs.existsSync(f));

  let newestSrc = null;
  let newestSrcMtime = 0;
  for (const srcFile of sourceFiles) {
    const m = fs.statSync(srcFile).mtimeMs;
    if (m > newestSrcMtime) {
      newestSrcMtime = m;
      newestSrc = path.relative(rootDir, srcFile);
    }
  }

  if (newestSrcMtime > distMtime) {
    return {
      distPresent: true,
      distFresh: false,
      distFiles,
      reason: `web/dist/index.html is stale (older than ${newestSrc}); run \`cd web && npm run build\``,
    };
  }

  return {
    distPresent: true,
    distFresh: true,
    distFiles,
    reason: null,
  };
}

/**
 * Runs the unified Cardo static governance & zero-leak scan across tracked +
 * untracked non-ignored files (including `docs/`) plus `web/dist` freshness
 * and bundle hygiene.
 */
export function runStaticGovernanceScan({ rootDir, requireDistFresh = false }) {
  const findings = [];
  const extraBlocklist = parseExtraBlocklist();
  const repoFiles = listRepoFiles(rootDir);

  for (const rel of repoFiles) {
    const full = path.join(rootDir, rel);
    if (!fs.existsSync(full)) continue;
    const stat = fs.statSync(full);
    if (!stat.isFile()) continue;

    const rawBuf = fs.readFileSync(full);
    if (isProbablyBinary(rawBuf, rel)) continue;
    const content = rawBuf.toString("utf8");
    const isLockfile = LOCKFILES.has(rel);
    const isDoc = rel === "AGENTS.md" || rel === "README.md" || rel.startsWith("docs/");

    // 1. Raw API key / token / PEM private key patterns (INCLUDING docs/)
    if (RAW_SECRET_RE.test(content)) {
      findings.push(`${rel}: raw API key / token pattern detected`);
    }
    if (
      rel !== "crates/cardo-core/src/redact.rs" &&
      PEM_PRIVATE_KEY_BLOCK_RE.test(content)
    ) {
      findings.push(`${rel}: raw PEM private key block detected`);
    }

    // 2. Generic non-test IPv4 guard (INCLUDING docs/, skipping third-party lockfiles)
    if (!isLockfile) {
      const flaggedIps = new Set();
      for (const m of content.matchAll(IPV4_RE)) {
        const ip = m[0];
        if (!isAllowedIpLiteral(ip)) {
          flaggedIps.add(ip);
        }
      }
      for (const ip of flaggedIps) {
        findings.push(`${rel}: non-test / public IPv4 address '${ip}'`);
      }
    }

    // 3. Optional extra blocklist via CARDO_SCAN_EXTRA_BLOCKLIST
    for (const needle of extraBlocklist) {
      if (content.includes(needle)) {
        findings.push(`${rel}: matched CARDO_SCAN_EXTRA_BLOCKLIST entry`);
      }
    }

    // 4. Non-RFC2606 email scan (skip third-party lockfiles)
    if (!isLockfile) {
      for (const m of content.matchAll(EMAIL_RE)) {
        const domain = m[1].toLowerCase();
        if (!ALLOWED_EMAIL_DOMAINS.has(domain)) {
          findings.push(`${rel}: non-RFC2606 email domain '${domain}'`);
        }
      }
    }

    // 5. Forbidden domain in code/config/web/deploy/scripts (docs/AGENTS/README document boundary)
    if (!isDoc && content.toLowerCase().includes(BANNED_DOMAIN)) {
      findings.push(`${rel}: forbidden domain reference`);
    }

    // 6. Broad CSS transition check in web/src
    if (rel.startsWith("web/src/")) {
      const checkText = rel.endsWith(".css") ? stripCssComments(content) : content;
      if (FORBIDDEN_TRANSITION_RE.test(checkText)) {
        findings.push(`${rel}: forbidden broad CSS transition ('all')`);
      }
    }
  }

  // 7. Scan built web/dist (when present) + enforce freshness when requested
  const distState = checkWebDistFreshness(rootDir);
  if (requireDistFresh && !distState.distFresh) {
    findings.push(`web/dist: ${distState.reason}`);
  }

  for (const full of distState.distFiles) {
    const rel = path.relative(rootDir, full);
    const rawBuf = fs.readFileSync(full);
    if (isProbablyBinary(rawBuf, rel)) continue;
    const content = rawBuf.toString("utf8");

    if (RAW_SECRET_RE.test(content)) {
      findings.push(`${rel}: raw API key / token pattern in web/dist`);
    }
    if (FORBIDDEN_TRANSITION_RE.test(content)) {
      findings.push(`${rel}: forbidden broad CSS transition in production bundle`);
    }
    for (const cdn of BANNED_CDN_PATTERNS) {
      if (content.toLowerCase().includes(cdn)) {
        findings.push(`${rel}: forbidden external CDN reference '${cdn}' in production bundle`);
      }
    }
    if (content.toLowerCase().includes(BANNED_DOMAIN)) {
      findings.push(`${rel}: forbidden domain in web/dist`);
    }
    for (const needle of extraBlocklist) {
      if (content.includes(needle)) {
        findings.push(`${rel}: matched CARDO_SCAN_EXTRA_BLOCKLIST entry in web/dist`);
      }
    }
  }

  // 8. Android Plan-2 zero-VPN hard guardrail
  const androidManifestPath = path.join(rootDir, "android", "app", "src", "main", "AndroidManifest.xml");
  if (fs.existsSync(androidManifestPath)) {
    const manifestContent = fs.readFileSync(androidManifestPath, "utf8");
    const forbiddenVpnPerm = ["BIND_VPN", "SERVICE"].join("_");
    const forbiddenVpnClass = ["Vpn", "Service"].join("");
    if (manifestContent.includes(forbiddenVpnPerm) || manifestContent.includes(forbiddenVpnClass)) {
      findings.push(
        "android/app/src/main/AndroidManifest.xml: forbidden Android VPN permission or service reference detected",
      );
    }
  }

  return {
    findings,
    stats: {
      scannedFiles: repoFiles.length,
      distFiles: distState.distFiles.length,
      distPresent: distState.distPresent,
      distFresh: distState.distFresh,
      distReason: distState.reason,
    },
  };
}
