#!/usr/bin/env node
/**
 * Cardo Dual-State Real-Browser Interactive Journey Gate
 *
 * Zero external dependencies (Node.js >= 22 built-ins + headless Chromium CDP).
 * Spawns an isolated ephemeral `cardo` instance on a random loopback port and
 * verifies BOTH unauthenticated (AuthGate) and authenticated (post-register)
 * dashboards across desktop (1440x900) and mobile (390x844) viewports:
 *   1. Non-empty #root post-login (catches stale embedded web/dist white-screen)
 *   2. Zero pageerror & zero console.error
 *   3. CLS < 0.10 across multi-step interactions
 *   4. Rapid 3x click on body/card causes zero accidental navigation or edit
 *   5. All 4 tabs (Hub/Network/AI Connect/Logs) + AccountDrawer + CommandPalette
 *      with getBoundingClientRect() zero overlap / zero viewport clipping
 *   6. 390px mobile effective content area (no sidebar devouring)
 *   7. Offline / blocked /api/* bounded degradation (0 infinite spinners)
 *   8. Strict Chromium process hygiene (ORPHAN_BEFORE == ORPHAN_AFTER)
 *
 * Usage:
 *   node scripts/verify-cardo-web-journey.mjs [--bin /path/to/cardo] [--json]
 */

import assert from "node:assert/strict";
import { execSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

let binOverride = process.env.CARDO_BIN || "";
let jsonOut = false;

for (let i = 2; i < process.argv.length; i++) {
  const arg = process.argv[i];
  if (arg === "--bin") {
    binOverride = process.argv[++i] || "";
  } else if (arg === "--json") {
    jsonOut = true;
  } else if (arg === "-h" || arg === "--help") {
    console.log("Usage: node scripts/verify-cardo-web-journey.mjs [--bin /path/to/cardo] [--json]");
    process.exit(0);
  } else {
    throw new Error(`Unknown argument: ${arg}`);
  }
}

const TARGET_DIR = process.env.CARGO_TARGET_DIR
  ? path.resolve(process.env.CARGO_TARGET_DIR)
  : path.join(REPO_ROOT, "target");
const CARDO_BIN = binOverride ? path.resolve(binOverride) : path.join(TARGET_DIR, "release", "cardo");

if (!fs.existsSync(CARDO_BIN)) {
  throw new Error(`Cardo binary not found at ${CARDO_BIN}. Build with npm --prefix web run build && cargo build --release --bin cardo.`);
}

function findChrome() {
  for (const c of [
    process.env.CHROME_BIN,
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  ]) {
    if (c && fs.existsSync(c)) return c;
  }
  throw new Error("No Chromium/Chrome binary found (set CHROME_BIN)");
}

function countOrphanChrome() {
  try {
    const out = execSync("pgrep -af chrom || true", { encoding: "utf8" });
    return out
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l && !l.includes("gemini-web-chrome-profile") && !l.includes("pgrep"))
      .length;
  } catch {
    return 0;
  }
}

function reservePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function waitReady(url, check) {
  for (let i = 0; i < 80; i++) {
    try {
      const r = await fetch(url);
      if (r.ok && (!check || (await check(r)))) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

class CdpClient {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    this.consoleErrors = [];
    this.pageErrors = [];
    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(ev.data.toString());
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      } else if (msg.method === "Runtime.exceptionThrown") {
        const desc =
          msg.params?.exceptionDetails?.exception?.description ||
          msg.params?.exceptionDetails?.text ||
          "exception";
        this.pageErrors.push(desc.split("\n")[0]);
      } else if (msg.method === "Runtime.consoleAPICalled" && msg.params?.type === "error") {
        const txt = (msg.params.args || []).map((a) => a.value ?? a.description ?? "").join(" ");
        this.consoleErrors.push(txt);
      }
    });
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expr) {
    const res = await this.send("Runtime.evaluate", {
      expression: expr,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error("JS eval error: " + JSON.stringify(res.exceptionDetails));
    }
    return res.result?.value;
  }
  async click(x, y, times = 1) {
    for (let i = 0; i < times; i++) {
      await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
      await this.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: i + 1 });
      await this.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: i + 1 });
      await new Promise((r) => setTimeout(r, 60));
    }
  }
  async key(key, code, modifiers = 0) {
    await this.send("Input.dispatchKeyEvent", { type: "keyDown", key, code, modifiers });
    await this.send("Input.dispatchKeyEvent", { type: "keyUp", key, code, modifiers });
  }
}

async function runJourney() {
  const chromeBin = findChrome();
  const orphanBefore = countOrphanChrome();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cardo-journey-"));
  const dataDir = path.join(tmpDir, "data");
  const secretsDir = path.join(tmpDir, "secrets");
  const chromeDir = path.join(tmpDir, "chrome");
  fs.mkdirSync(dataDir, { mode: 0o700 });
  fs.mkdirSync(secretsDir, { mode: 0o700 });
  fs.mkdirSync(chromeDir, { mode: 0o700 });

  const cardoPort = await reservePort();
  const chromePort = await reservePort();

  const adminFile = path.join(secretsDir, "admin.tok");
  const sessFile = path.join(secretsDir, "sess.tok");
  fs.writeFileSync(adminFile, "journey_admin_" + crypto.randomBytes(12).toString("hex") + "\n", { mode: 0o600 });
  fs.writeFileSync(sessFile, crypto.randomBytes(32).toString("hex") + "\n", { mode: 0o600 });

  const cfgPath = path.join(tmpDir, "cardo.yaml");
  fs.writeFileSync(
    cfgPath,
    `version: 1
server:
  bind_host: "127.0.0.1"
  port: ${cardoPort}
  data_dir: "${dataDir}"
  drain_timeout_secs: 3
identity:
  admin_bearer_token: "file:${adminFile}"
  admin_session_secret: "file:${sessFile}"
vault:
  enforce_mode_0600: true
portal:
  title: "Cardo Journey Test"
  groups:
    - id: "local"
      title: "Core"
      services:
        - id: "cardo-self"
          name: "Cardo Hub"
          local_url: "http://127.0.0.1:${cardoPort}"
          health_url: "http://127.0.0.1:${cardoPort}/healthz"
`,
    { mode: 0o600 }
  );

  const cardoProc = spawn(CARDO_BIN, ["--config", cfgPath], {
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, RUST_LOG: "cardo=warn" },
  });
  const chromeProc = spawn(
    chromeBin,
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      `--remote-debugging-port=${chromePort}`,
      `--user-data-dir=${chromeDir}`,
      "about:blank",
    ],
    { stdio: ["ignore", "pipe", "pipe"], detached: true }
  );

  const report = { ok: false, bin: CARDO_BIN, orphanBefore, orphanAfter: -1, checks: {} };

  try {
    await waitReady(`http://127.0.0.1:${cardoPort}/healthz`);

    let wsUrl = "";
    await waitReady(`http://127.0.0.1:${chromePort}/json/list`, async (r) => {
      const list = await r.json();
      const page = list.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
      if (page) {
        wsUrl = page.webSocketDebuggerUrl;
        return true;
      }
      return false;
    });

    const ws = new WebSocket(wsUrl);
    await new Promise((res, rej) => {
      ws.addEventListener("open", res);
      ws.addEventListener("error", rej);
    });
    const cdp = new CdpClient(ws);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", {
      source: `
        window.__cls = 0;
        try {
          new PerformanceObserver((list) => {
            for (const e of list.getEntries()) if (!e.hadRecentInput) window.__cls += e.value;
          }).observe({ type: "layout-shift", buffered: true });
        } catch {}
      `,
    });

    const inspectDom = async (label) =>
      cdp.eval(`(() => {
        const vw = window.innerWidth, sw = document.documentElement.scrollWidth;
        const main = document.querySelector("main");
        const mr = main ? main.getBoundingClientRect() : null;
        const navs = [...document.querySelectorAll("nav a, nav button, [role=tab], header button")].filter((el) => {
          const r = el.getBoundingClientRect();
          const s = getComputedStyle(el);
          return r.width > 0 && r.height > 0 && s.display !== "none" && s.visibility !== "hidden";
        });
        const rects = navs.map((el) => {
          const r = el.getBoundingClientRect();
          return {
            l: (el.innerText || el.getAttribute("aria-label") || el.tagName).trim().slice(0, 22),
            left: Math.round(r.left), top: Math.round(r.top),
            right: Math.round(r.right), bottom: Math.round(r.bottom),
          };
        });
        const overlaps = [], clipped = [];
        for (let i = 0; i < rects.length; i++) {
          if (rects[i].right > vw + 2 || rects[i].left < -2) clipped.push(rects[i]);
          for (let j = i + 1; j < rects.length; j++) {
            const ox = Math.min(rects[i].right, rects[j].right) - Math.max(rects[i].left, rects[j].left);
            const oy = Math.min(rects[i].bottom, rects[j].bottom) - Math.max(rects[i].top, rects[j].top);
            if (ox > 2 && oy > 2) overlaps.push([rects[i].l, rects[j].l, ox, oy]);
          }
        }
        const overlays = [...document.querySelectorAll("[role=dialog], .drawer, .palette-dialog, .palette")].filter((el) => {
          const r = el.getBoundingClientRect();
          const s = getComputedStyle(el);
          return r.width > 10 && r.height > 10 && s.display !== "none" && s.visibility !== "hidden";
        }).map((el) => {
          const r = el.getBoundingClientRect();
          return { cls: (el.className || "").toString().slice(0, 32), z: getComputedStyle(el).zIndex, overflow: r.right > vw + 2 || r.left < -2 };
        });
        return {
          label: ${JSON.stringify(label)},
          path: location.pathname + location.hash,
          sw, vw, horizOverflow: sw > vw + 1,
          mainRect: mr ? { left: Math.round(mr.left), top: Math.round(mr.top), w: Math.round(mr.width), h: Math.round(mr.height) } : null,
          navCount: rects.length, overlaps, clipped, overlays,
          cls: Number((window.__cls || 0).toFixed(5)),
          textLen: (document.body?.innerText || "").trim().length,
        };
      })()`);

    // 1. Unauthenticated AuthGate (1440x900)
    cdp.consoleErrors = [];
    cdp.pageErrors = [];
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    await cdp.send("Page.navigate", { url: `http://127.0.0.1:${cardoPort}/` });
    await new Promise((r) => setTimeout(r, 1200));
    const unauthSnap = await inspectDom("unauth_1440");
    assert.ok(unauthSnap.textLen > 50, "Unauthenticated AuthGate must render visible text");
    assert.equal(cdp.pageErrors.length, 0, `Unauth pageErrors: ${cdp.pageErrors.join("; ")}`);
    assert.equal(cdp.consoleErrors.length, 0, `Unauth consoleErrors: ${cdp.consoleErrors.join("; ")}`);
    assert.ok(unauthSnap.cls < 0.1, `Unauth CLS must be < 0.1, got ${unauthSnap.cls}`);
    assert.equal(unauthSnap.horizOverflow, false, "Unauth must have no horizontal overflow");
    report.checks.unauth_1440 = unauthSnap;

    // 2. Register operator & inject cardo_session cookie
    const pass = "JourneyPass!2026_" + crypto.randomBytes(6).toString("hex");
    const regRes = await fetch(`http://127.0.0.1:${cardoPort}/api/auth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        username: "journeyop",
        password: pass,
        display_name: "Journey Operator",
        email: "journey@example.com",
      }),
    });
    assert.equal(regRes.status, 201, `POST /api/auth/register expected 201, got ${regRes.status}`);
    const cookiePair = (regRes.headers.get("set-cookie") || "").split(";")[0];
    assert.ok(cookiePair.includes("cardo_session="), "register must return cardo_session cookie");
    const [cname, ...cval] = cookiePair.split("=");
    await cdp.send("Network.setCookie", {
      name: cname.trim(),
      value: cval.join("=").trim(),
      url: `http://127.0.0.1:${cardoPort}/`,
      httpOnly: true,
    });

    // 3. Authenticated Dual-Viewport Journey (1440x900 & 390x844)
    for (const vp of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) {
      cdp.consoleErrors = [];
      cdp.pageErrors = [];
      await cdp.send("Network.setBlockedURLs", { urls: [] });
      await cdp.send("Emulation.setDeviceMetricsOverride", {
        width: vp.width,
        height: vp.height,
        deviceScaleFactor: 1,
        mobile: vp.width < 600,
      });
      await cdp.send("Page.navigate", { url: `http://127.0.0.1:${cardoPort}/` });
      await new Promise((r) => setTimeout(r, 1400));

      const init = await inspectDom(`auth_${vp.width}_initial`);
      assert.ok(init.textLen > 100, `Authenticated dashboard @ ${vp.width} must not white-screen (textLen=${init.textLen})`);
      assert.ok(init.navCount >= 4, `Authenticated dashboard @ ${vp.width} must render >=4 nav controls (got ${init.navCount})`);
      assert.equal(init.horizOverflow, false, `Auth @ ${vp.width} horizontal overflow`);
      assert.equal(init.overlaps.length, 0, `Auth @ ${vp.width} nav overlaps: ${JSON.stringify(init.overlaps)}`);
      assert.equal(init.clipped.length, 0, `Auth @ ${vp.width} nav clipped: ${JSON.stringify(init.clipped)}`);
      if (vp.width === 390) {
        assert.ok(init.mainRect && init.mainRect.w >= 340 && init.mainRect.top < 120, `390px mainRect invalid: ${JSON.stringify(init.mainRect)}`);
      }

      // Rapid 3x click on body heading/card
      const bodyPt = await cdp.eval(`(() => {
        const el = document.querySelector("main h1, main h2, main .card, main section");
        if (!el) return null;
        const r = el.getBoundingClientRect();
        return { x: Math.round(r.left + Math.min(r.width / 2, 40)), y: Math.round(r.top + Math.min(r.height / 2, 16)) };
      })()`);
      if (bodyPt) {
        const p0 = await cdp.eval(`location.pathname + location.hash`);
        await cdp.click(bodyPt.x, bodyPt.y, 3);
        await new Promise((r) => setTimeout(r, 200));
        const p1 = await cdp.eval(`location.pathname + location.hash`);
        const activeTag = await cdp.eval(`document.activeElement?.tagName || ""`);
        assert.equal(p0, p1, `Rapid 3x click @ ${vp.width} triggered unexpected navigation ${p0} -> ${p1}`);
        assert.ok(!["INPUT", "TEXTAREA"].includes(activeTag), `Rapid 3x click @ ${vp.width} unexpectedly focused ${activeTag}`);
      }

      // Cycle all visible nav tabs + return
      const tabs = await cdp.eval(`(() => {
        return [...document.querySelectorAll("nav a, nav button, [role=tab]")].filter((el) => {
          const r = el.getBoundingClientRect();
          return r.width > 10 && r.height > 10 && r.top >= 0 && r.bottom <= window.innerHeight;
        }).map((el) => {
          const r = el.getBoundingClientRect();
          return { l: (el.innerText || "tab").trim().slice(0, 20), x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
        });
      })()`);
      assert.ok(tabs.length >= 4, `Expected >=4 visible tabs @ ${vp.width}, got ${tabs.length}`);
      for (const t of tabs.slice(0, 6)) {
        await cdp.click(t.x, t.y, 1);
        await new Promise((r) => setTimeout(r, 350));
        const snap = await inspectDom(`tab:${t.l}`);
        assert.equal(snap.horizOverflow, false, `Overflow on tab ${t.l} @ ${vp.width}`);
        assert.equal(snap.overlaps.length, 0, `Overlaps on tab ${t.l} @ ${vp.width}`);
      }
      await cdp.click(tabs[0].x, tabs[0].y, 1);
      await new Promise((r) => setTimeout(r, 250));

      // AccountDrawer open/close
      const accBtn = await cdp.eval(`(() => {
        const b = [...document.querySelectorAll("header button")].find((el) => /journey|account|operator/i.test(el.innerText || el.getAttribute("aria-label") || ""));
        if (!b) return null;
        const r = b.getBoundingClientRect();
        return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
      })()`);
      if (accBtn) {
        await cdp.click(accBtn.x, accBtn.y, 1);
        await new Promise((r) => setTimeout(r, 350));
        const drSnap = await inspectDom("drawer_open");
        assert.ok(drSnap.overlays.every((o) => !o.overflow), `Drawer overflow @ ${vp.width}: ${JSON.stringify(drSnap.overlays)}`);
        await cdp.key("Escape", "Escape", 0);
        await new Promise((r) => setTimeout(r, 250));
      }

      // CommandPalette open/close
      await cdp.key("k", "KeyK", 2);
      await new Promise((r) => setTimeout(r, 300));
      const palSnap = await inspectDom("palette_open");
      assert.ok(palSnap.overlays.every((o) => !o.overflow), `Palette overflow @ ${vp.width}: ${JSON.stringify(palSnap.overlays)}`);
      await cdp.key("Escape", "Escape", 0);
      await new Promise((r) => setTimeout(r, 200));

      const finalCls = await cdp.eval(`Number((window.__cls || 0).toFixed(5))`);
      assert.ok(finalCls < 0.1, `Auth @ ${vp.width} CLS must be < 0.1, got ${finalCls}`);
      assert.equal(cdp.pageErrors.length, 0, `Auth @ ${vp.width} pageErrors: ${cdp.pageErrors.join("; ")}`);
      assert.equal(cdp.consoleErrors.length, 0, `Auth @ ${vp.width} consoleErrors: ${cdp.consoleErrors.join("; ")}`);

      report.checks[`auth_${vp.width}x${vp.height}`] = {
        cls: finalCls,
        tabsVisited: tabs.length,
        mainRect: init.mainRect,
        pageErrors: cdp.pageErrors.length,
        consoleErrors: cdp.consoleErrors.length,
      };
    }

    // 4. Offline / Blocked /api/* bounded degradation
    cdp.consoleErrors = [];
    cdp.pageErrors = [];
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await cdp.send("Network.setBlockedURLs", { urls: ["*/api/*"] });
    await cdp.send("Page.navigate", { url: `http://127.0.0.1:${cardoPort}/` });
    await new Promise((r) => setTimeout(r, 2500));
    const offline = await cdp.eval(`(() => {
      const txt = (document.body?.innerText || "").trim();
      const spinners = [...document.querySelectorAll("[class*=spin], [class*=loading], [aria-busy=true]")].filter((el) => {
        const r = el.getBoundingClientRect();
        const s = getComputedStyle(el);
        return r.width > 0 && r.height > 0 && s.display !== "none" && s.visibility !== "hidden";
      }).length;
      return {
        spinners,
        hasDegradedNotice: /(fail|error|offline|unavailable|retry|disconnected)/i.test(txt),
        textLen: txt.length,
      };
    })()`);
    assert.equal(offline.spinners, 0, `Offline degradation left ${offline.spinners} spinners`);
    assert.equal(offline.hasDegradedNotice, true, "Offline degradation must show explicit error/retry state");
    assert.equal(cdp.pageErrors.length, 0, `Offline pageErrors: ${cdp.pageErrors.join("; ")}`);
    report.checks.offline_degradation = offline;

    ws.close();
    report.ok = true;
  } finally {
    try { cardoProc.kill("SIGTERM"); } catch {}
    try { process.kill(-chromeProc.pid, "SIGTERM"); } catch {}
    await new Promise((r) => setTimeout(r, 400));
    try { cardoProc.kill("SIGKILL"); } catch {}
    try { process.kill(-chromeProc.pid, "SIGKILL"); } catch {}
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  report.orphanAfter = countOrphanChrome();
  assert.equal(
    report.orphanAfter,
    report.orphanBefore,
    `Chromium orphan leak detected: before=${report.orphanBefore}, after=${report.orphanAfter}`
  );

  if (jsonOut) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(
      `[PASS] Cardo Dual-State Journey: unauth + auth (1440x900 CLS=${report.checks.auth_1440x900.cls}, 390x844 CLS=${report.checks.auth_390x844.cls}) + offline_degrade + orphans(${report.orphanBefore}==${report.orphanAfter})`
    );
  }
}

runJourney().catch((err) => {
  console.error("[FAIL] Cardo Dual-State Journey:", err?.stack || err);
  process.exit(1);
});
