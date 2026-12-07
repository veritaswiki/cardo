import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(THIS_DIR, "..");
const SRC_ROOT = path.join(WEB_ROOT, "src");
const STYLES_DIR = path.join(SRC_ROOT, "styles");
const VIEWS_DIR = path.join(SRC_ROOT, "views");

function stripCssComments(css: string): string {
  return css.replace(/\/\*[\s\S]*?\*\//g, "");
}

function loadBundledAppCss(stylesDir: string): string {
  const entry = fs.readFileSync(path.join(stylesDir, "app.css"), "utf8");
  const imports = [...entry.matchAll(/@import\s+["']\.\/([^"']+)["']\s*;/g)];
  if (imports.length === 0) return entry;
  return imports
    .map((m) => fs.readFileSync(path.join(stylesDir, m[1]!), "utf8"))
    .join("\n");
}

function parseHexToRgb(hex: string): [number, number, number] {
  const clean = hex.replace("#", "").trim();
  const full =
    clean.length === 3
      ? clean
          .split("")
          .map((c) => c + c)
          .join("")
      : clean;
  return [
    Number.parseInt(full.slice(0, 2), 16),
    Number.parseInt(full.slice(2, 4), 16),
    Number.parseInt(full.slice(4, 6), 16),
  ];
}

function relativeLuminance([r, g, b]: [number, number, number]): number {
  const toLinear = (v: number) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
}

function contrastRatio(hexA: string, hexB: string): number {
  const la = relativeLuminance(parseHexToRgb(hexA));
  const lb = relativeLuminance(parseHexToRgb(hexB));
  const lighter = Math.max(la, lb);
  const darker = Math.min(la, lb);
  return (lighter + 0.05) / (darker + 0.05);
}

function extractThemeTokens(css: string, selector: string): Record<string, string> {
  const idx = css.indexOf(selector);
  if (idx === -1) return {};
  const open = css.indexOf("{", idx);
  const close = css.indexOf("}", open);
  const block = css.slice(open + 1, close);
  const out: Record<string, string> = {};
  for (const match of block.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
    if (match[1] && match[2]) {
      out[match[1]] = match[2].trim();
    }
  }
  return out;
}

describe("Cardo Design Craft Constitution (DESIGN.md)", () => {
  const tokensCss = stripCssComments(
    fs.readFileSync(path.join(STYLES_DIR, "tokens.css"), "utf8"),
  );
  const appCss = stripCssComments(loadBundledAppCss(STYLES_DIR));
  const combinedCss = `${tokensCss}\n${appCss}`;

  it("enforces per-file CSS LOC ceiling (<= 850 lines per stylesheet under web/src/styles/)", () => {
    const cssFiles = fs
      .readdirSync(STYLES_DIR)
      .filter((f) => f.endsWith(".css"))
      .sort();
    expect(cssFiles.length).toBeGreaterThanOrEqual(6);
    const appEntry = fs.readFileSync(path.join(STYLES_DIR, "app.css"), "utf8");
    const importedFiles = [...appEntry.matchAll(/@import\s+["']\.\/([^"']+)["']\s*;/g)].map(
      (m) => m[1]!,
    );
    expect(importedFiles).toEqual([
      "base.css",
      "primitives.css",
      "views.css",
      "overlays.css",
      "responsive.css",
    ]);
    for (const file of cssFiles) {
      const content = fs.readFileSync(path.join(STYLES_DIR, file), "utf8");
      const trimmed = content.endsWith("\n") ? content.slice(0, -1) : content;
      const lineCount = trimmed.length === 0 ? 0 : trimmed.split(/\r?\n/).length;
      expect(
        lineCount,
        `${file} has ${lineCount} lines (ceiling 850)`,
      ).toBeLessThanOrEqual(850);
    }
  });

  it("enforces zero !important, zero transition:all, zero 100vh, and zero ALL-CAPS text-transform", () => {
    expect(combinedCss).not.toMatch(/!\s*important/i);
    expect(combinedCss).not.toMatch(/transition(?:-property)?\s*:[^;{}]*\ball\b/i);
    expect(combinedCss).not.toMatch(/\b100vh\b/i);
    expect(combinedCss).toContain("100dvh");
    expect(combinedCss).not.toMatch(/text-transform\s*:\s*uppercase/i);
  });

  it("forbids unreadable micro font sizes (< 11px) and font-weight shifts on hover/active/selected", () => {
    const smallFonts: string[] = [];
    for (const match of appCss.matchAll(/font-size\s*:\s*([0-9.]+)px/gi)) {
      const px = Number.parseFloat(match[1] ?? "99");
      if (px < 11) smallFonts.push(`${px}px`);
    }
    expect(smallFonts, `Micro font sizes < 11px forbidden: ${smallFonts.join(", ")}`).toEqual([]);

    const interactiveWeightShifts: string[] = [];
    for (const match of appCss.matchAll(/([^{}]*(?::hover|:active|\[aria-current|-active)[^{}]*)\{([^}]*)\}/gi)) {
      const sel = match[1]?.trim() ?? "";
      const body = match[2] ?? "";
      if (/font-weight\s*:/i.test(body)) {
        interactiveWeightShifts.push(sel);
      }
    }
    expect(
      interactiveWeightShifts,
      `font-weight shift on hover/active/selected causes horizontal jitter: ${interactiveWeightShifts.join(", ")}`,
    ).toEqual([]);
  });

  it("locks DESIGN.md v2.0 Carbon Noir, Crisp White, Cobalt Blue (#1967D2), and @container responsive panels", () => {
    const dark = extractThemeTokens(tokensCss, ":root {");
    const light = extractThemeTokens(tokensCss, ':root[data-theme="light"] {');

    // Carbon Noir (Dark)
    expect(dark["--bg-canvas"]?.toUpperCase()).toBe("#0B0D0C");
    expect(dark["--bg-surface"]?.toUpperCase()).toBe("#121614");
    expect(dark["--bg-hover"]?.toUpperCase()).toBe("#182A1F");
    expect(dark["--ink-primary"]?.toUpperCase()).toBe("#F0F2F1");
    expect(dark["--accent"]?.toUpperCase()).toBe("#1967D2");
    expect(dark["--accent-ink"]?.toUpperCase()).toBe("#60A5FA");

    // Crisp White (Light)
    expect(light["--bg-canvas"]?.toUpperCase()).toBe("#F7F7F7");
    expect(light["--bg-surface"]?.toUpperCase()).toBe("#FFFFFF");
    expect(light["--ink-primary"]?.toUpperCase()).toBe("#141414");
    expect(light["--accent"]?.toUpperCase()).toBe("#1967D2");

    // Legacy Obsidian / Warm Ceramic tokens removed
    expect(tokensCss.toLowerCase()).not.toContain("#0a0c10");
    expect(tokensCss.toLowerCase()).not.toContain("#f5f4f0");

    // Container-query responsive panels & card grids
    expect(appCss).toContain("container-type: inline-size");
    expect(appCss).toContain("@container");
  });

  it("enforces WCAG AA >= 4.5:1 contrast for primary, secondary, and muted inks on Dark & Light surfaces", () => {
    const dark = extractThemeTokens(tokensCss, ":root {");
    const light = extractThemeTokens(tokensCss, ':root[data-theme="light"] {');

    const surfaces = ["--bg-canvas", "--bg-surface", "--bg-elevated"];
    const inks = ["--ink-primary", "--ink-secondary", "--ink-muted"];

    for (const [themeName, tokens] of [
      ["dark", dark],
      ["light", light],
    ] as const) {
      for (const surf of surfaces) {
        for (const ink of inks) {
          const sHex = tokens[surf];
          const iHex = tokens[ink];
          expect(sHex, `Missing ${surf} in ${themeName}`).toMatch(/^#[0-9a-f]{6}$/i);
          expect(iHex, `Missing ${ink} in ${themeName}`).toMatch(/^#[0-9a-f]{6}$/i);
          const ratio = contrastRatio(iHex!, sHex!);
          expect(
            ratio,
            `${themeName} ${ink} (${iHex}) on ${surf} (${sHex}) ratio=${ratio.toFixed(2)} < 4.5`,
          ).toBeGreaterThanOrEqual(4.5);
        }
      }
    }
  });

  it("enforces Emil Kowalski physical motion, typography craft, mobile native ergonomics, and semantic --z-* layers", () => {
    // Typography & scrollbar craft
    expect(appCss).toContain("scrollbar-gutter: stable");
    expect(appCss).toContain("text-wrap: balance");
    expect(appCss).toContain("text-wrap: pretty");
    expect(appCss).toContain("tabular-nums");

    // Emil Kowalski physical motion
    expect(combinedCss).toContain("cubic-bezier(0.23, 1, 0.32, 1)");
    expect(appCss).toContain("scale(0.97)");
    expect(appCss).toContain("scale(0.96)");
    expect(appCss).not.toMatch(/scale\(\s*0\s*\)/);
    expect(appCss).toContain("prefers-reduced-motion: reduce");

    // Mobile 11-point native ergonomics
    expect(appCss).toContain("touch-action: manipulation");
    expect(appCss).toContain("-webkit-tap-highlight-color: transparent");
    expect(appCss).toContain("@media (hover: hover) and (pointer: fine)");
    expect(appCss).toMatch(/font-size\s*:\s*16px/);
    expect(appCss).toContain("env(safe-area-inset-bottom)");

    // Complete semantic z-index scale (zero magic layer numbers)
    for (const zTok of [
      "--z-header",
      "--z-nav",
      "--z-scrim",
      "--z-drawer",
      "--z-modal",
      "--z-popover",
      "--z-toast",
    ]) {
      expect(tokensCss).toContain(`${zTok}:`);
      expect(appCss).toContain(`var(${zTok})`);
    }
  });

  it("enforces Zero-Pill metadata discipline across views (<= 12 high-signal policy/status Badges)", () => {
    const viewFiles = fs
      .readdirSync(VIEWS_DIR)
      .filter((f) => f.endsWith(".tsx"))
      .map((f) => path.join(VIEWS_DIR, f));
    let badgeCount = 0;
    for (const file of viewFiles) {
      const src = fs.readFileSync(file, "utf8");
      badgeCount += (src.match(/<Badge\b/g) ?? []).length;
    }
    expect(
      badgeCount,
      `Zero-Pill violation: ${badgeCount} <Badge> usages across views (ceiling 12)`,
    ).toBeLessThanOrEqual(12);

    const designDocPath = path.join(WEB_ROOT, "..", "DESIGN.md");
    expect(fs.existsSync(designDocPath)).toBe(true);
    const designDoc = fs.readFileSync(designDocPath, "utf8");
    expect(designDoc).toContain("Auth Gate");
    expect(designDoc).toContain("Operator Account Trigger");
    expect(designDoc).toContain("Account Drawer");

    // Multi-tenant surfaces maintain Zero-Pill discipline and deterministic entity hooks.
    const authComponents = [
      ["AuthGate.tsx", 'data-cardo-entity="auth-gate"'],
      ["OperatorAccountButton.tsx", 'data-cardo-entity="operator-account"'],
      ["AccountDrawer.tsx", 'entity="account-drawer"'],
    ] as const;
    let authBadgeCount = 0;
    for (const [file, marker] of authComponents) {
      const src = fs.readFileSync(
        path.join(SRC_ROOT, "components", file),
        "utf8",
      );
      expect(src, `${file} missing semantic marker ${marker}`).toContain(marker);
      authBadgeCount += (src.match(/<Badge\b/g) ?? []).length;
    }
    expect(
      authBadgeCount,
      `Zero-Pill violation in auth components: ${authBadgeCount} <Badge> usages (ceiling 4)`,
    ).toBeLessThanOrEqual(4);
  });
});
