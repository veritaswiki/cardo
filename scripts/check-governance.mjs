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
    `[PASS] Static governance scan: 0 leaks/violations across ${stats.scannedFiles} repo files; ${distNote} (${elapsed}s)`,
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
    runStep("Web tests", "npm", ["test"], webDir);
    runStep("Web build", "npm", ["run", "build"], webDir);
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
