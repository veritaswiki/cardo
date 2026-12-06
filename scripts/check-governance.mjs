#!/usr/bin/env node
/**
 * Cardo Single-Command Architecture & Governance Gate (Zero-Dependency Node 22 ESM).
 *
 * Modes:
 *   node scripts/check-governance.mjs               # Fast (~1s) static zero-leak & freshness scan
 *   node scripts/check-governance.mjs --all         # Rust fmt/clippy/test + Web typecheck/test/build + fresh static scan
 *   node scripts/check-governance.mjs --release-e2e # --all + cargo build --release + full E2E suite
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";

const DEFAULT_MAX_PROD_LOC = 650;
// Monotonic LOC ratchet: legacy files above 650 LOC are pinned at their current
// line count and may only shrink. All newly created or modularized files must stay <= 650 LOC.
const LEGACY_LOC_RATCHET = {
  "crates/cardo-core/src/config/validate.rs": 656,
  "crates/cardo-core/src/module.rs": 678,
  "crates/cardo-core/src/update.rs": 955,
  "crates/cardo-kernel/src/api/auth.rs": 1428,
  "crates/cardo-kernel/src/api/control.rs": 696,
  "crates/cardo-kernel/src/api/workspaces.rs": 924,
  "crates/cardo-kernel/src/http_util.rs": 783,
  "crates/cardo-kernel/src/proxy/mcp.rs": 868,
  "crates/cardo-kernel/src/proxy/models.rs": 693,
  "crates/cardo-modules/src/ai_pipe/mcp_policy.rs": 770,
  "crates/cardo-modules/src/control_mcp.rs": 901,
  "crates/cardo-modules/src/identity/oauth_server.rs": 1386,
  "web/src/views/NetworkView.tsx": 675,
};

function walkFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === "dist" || entry.name === "target" || entry.name.startsWith(".")) {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function countRustProdLoc(content) {
  const lines = content.replace(/\r?\n$/, "").split(/\r?\n/);
  let count = 0;
  for (const line of lines) {
    if (/^\s*#\[cfg\(test\)\]/.test(line)) break;
    count += 1;
  }
  return count;
}

function runLocRatchetScan(rootDir) {
  const violations = [];
  let checked = 0;

  for (const full of walkFiles(path.join(rootDir, "crates"))) {
    if (!full.endsWith(".rs")) continue;
    const rel = path.relative(rootDir, full).split(path.sep).join("/");
    const base = path.basename(full);
    if (
      rel.includes("/tests/") ||
      rel.includes("/benches/") ||
      rel.includes("/examples/") ||
      base === "tests.rs" ||
      base === "build.rs" ||
      base.endsWith("_test.rs") ||
      base.endsWith("_tests.rs")
    ) {
      continue;
    }
    checked += 1;
    const loc = countRustProdLoc(fs.readFileSync(full, "utf8"));
    const cap = LEGACY_LOC_RATCHET[rel] ?? DEFAULT_MAX_PROD_LOC;
    if (loc > cap) {
      violations.push(`LOC ratchet violation: ${rel} has ${loc} prod lines (max ${cap})`);
    }
  }

  for (const full of walkFiles(path.join(rootDir, "web", "src"))) {
    if (!full.endsWith(".ts") && !full.endsWith(".tsx")) continue;
    const rel = path.relative(rootDir, full).split(path.sep).join("/");
    checked += 1;
    const loc = fs.readFileSync(full, "utf8").replace(/\r?\n$/, "").split(/\r?\n/).length;
    const cap = LEGACY_LOC_RATCHET[rel] ?? DEFAULT_MAX_PROD_LOC;
    if (loc > cap) {
      violations.push(`LOC ratchet violation: ${rel} has ${loc} lines (max ${cap})`);
    }
  }

  return { violations, checked };
}

import path from "node:path";
import { fileURLToPath } from "node:url";
import { runStaticGovernanceScan } from "./e2e/static-scan.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

function printUsage() {
  console.log(`Usage: node scripts/check-governance.mjs [options]

Options:
  --all                Run Rust fmt/clippy/test + Web typecheck/test/build + static scan (strict dist freshness)
  --release-e2e        Run --all + release workspace build + full real-process E2E harness
  --require-dist-fresh Fail fast scan if web/dist is missing or older than web/src
  -h, --help           Show this help message
`);
}

function runStep(label, command, args, cwd = REPO_ROOT) {
  console.log(`\n[gate] ${label}: ${command} ${args.join(" ")}`);
  const started = Date.now();
  const res = spawnSync(command, args, {
    cwd,
    stdio: "inherit",
    env: process.env,
  });
  const elapsed = ((Date.now() - started) / 1000).toFixed(2);
  if (res.status !== 0) {
    console.error(`[FAIL] ${label} exited with code ${res.status ?? 1} (${elapsed}s)`);
    process.exit(res.status ?? 1);
  }
  console.log(`[PASS] ${label} (${elapsed}s)`);
}

function runStaticGate(requireDistFresh) {
  const started = Date.now();
  const { findings, stats } = runStaticGovernanceScan({
    rootDir: REPO_ROOT,
    requireDistFresh,
  });
  const locRatchet = runLocRatchetScan(REPO_ROOT);
  findings.push(...locRatchet.violations);
  const elapsed = ((Date.now() - started) / 1000).toFixed(2);

  if (findings.length > 0) {
    console.error(`\n[FAIL] Static governance scan found ${findings.length} issue(s) (${elapsed}s):`);
    for (const item of findings) {
      console.error(`  - ${item}`);
    }
    process.exit(1);
  }

  const distNote = stats.distFresh
    ? `web/dist fresh (${stats.distFiles} assets)`
    : stats.distPresent
      ? `web/dist present but stale (${stats.distReason})`
      : "web/dist not built yet";
  console.log(
    `[PASS] Static governance scan: 0 leaks/violations across ${stats.scannedFiles} repo files (LOC ratchet: ${locRatchet.checked} prod files OK); ${distNote} (${elapsed}s)`,
  );
}

function main() {
  const args = new Set(process.argv.slice(2));
  if (args.has("-h") || args.has("--help")) {
    printUsage();
    return;
  }

  const knownFlags = new Set(["--all", "--release-e2e", "--require-dist-fresh"]);
  for (const arg of args) {
    if (!knownFlags.has(arg)) {
      console.error(`Unknown option: ${arg}`);
      printUsage();
      process.exit(2);
    }
  }

  const runReleaseE2e = args.has("--release-e2e");
  const runAll = args.has("--all") || runReleaseE2e;
  const requireDistFresh = args.has("--require-dist-fresh") || runAll;

  if (runAll) {
    runStep("Rust format", "cargo", ["fmt", "--all", "--", "--check"]);
    runStep("Rust clippy", "cargo", [
      "clippy",
      "--workspace",
      "--all-targets",
      "--",
      "-D",
      "warnings",
    ]);
    runStep("Rust tests", "cargo", ["test", "--workspace"]);

    const webDir = path.join(REPO_ROOT, "web");
    runStep("Web typecheck", "npm", ["run", "typecheck"], webDir);
    runStep("Web build", "npm", ["run", "build"], webDir);
    runStep("Web tests", "npm", ["test"], webDir);
  }

  runStaticGate(requireDistFresh);

  if (runReleaseE2e) {
    runStep("Release build", "cargo", ["build", "--release", "--workspace"]);
    runStep("Real-process E2E harness", "node", [
      path.join(REPO_ROOT, "scripts", "verify-e2e.mjs"),
    ]);
  }
}

main();
