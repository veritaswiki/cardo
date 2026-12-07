import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(THIS_DIR, "..");
const SRC_ROOT = path.join(WEB_ROOT, "src");
const TEST_ROOT = path.join(WEB_ROOT, "test");
const VIEWS_DIR = path.join(SRC_ROOT, "views");

function walkFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(full));
    } else if (entry.isFile()) {
      results.push(full);
    }
  }
  return results.sort();
}

function stripCssComments(css: string): string {
  return css.replace(/\/\*[\s\S]*?\*\//g, "");
}

function extractCssSelectors(css: string): string[] {
  const clean = stripCssComments(css);
  const selectors: string[] = [];
  let buf = "";
  let i = 0;

  while (i < clean.length) {
    const ch = clean[i];
    if (ch === "{") {
      const header = buf.trim();
      buf = "";
      if (header.startsWith("@keyframes")) {
        let depth = 1;
        i += 1;
        while (i < clean.length && depth > 0) {
          if (clean[i] === "{") depth += 1;
          else if (clean[i] === "}") depth -= 1;
          i += 1;
        }
        continue;
      }
      if (header.startsWith("@media") || header.startsWith("@supports")) {
        i += 1;
        continue;
      }
      if (header.length > 0) {
        selectors.push(header);
      }
      let depth = 1;
      i += 1;
      while (i < clean.length && depth > 0) {
        if (clean[i] === "{") depth += 1;
        else if (clean[i] === "}") depth -= 1;
        i += 1;
      }
      continue;
    }
    if (ch === "}") {
      buf = "";
      i += 1;
      continue;
    }
    buf += ch;
    i += 1;
  }

  return selectors;
}

function extractModuleSpecifiers(
  tsSource: string,
  fileName = "probe.tsx",
): {
  staticSpecifiers: string[];
  dynamicSpecifiers: string[];
  dynamicExpressions: string[];
} {
  const sf = ts.createSourceFile(
    fileName,
    tsSource,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TSX,
  );
  const staticSpecifiers: string[] = [];
  const dynamicSpecifiers: string[] = [];
  const dynamicExpressions: string[] = [];

  function visit(node: ts.Node) {
    if (
      ts.isImportDeclaration(node) &&
      ts.isStringLiteralLike(node.moduleSpecifier)
    ) {
      staticSpecifiers.push(node.moduleSpecifier.text);
    } else if (
      ts.isExportDeclaration(node) &&
      node.moduleSpecifier &&
      ts.isStringLiteralLike(node.moduleSpecifier)
    ) {
      staticSpecifiers.push(node.moduleSpecifier.text);
    } else if (
      ts.isImportEqualsDeclaration(node) &&
      ts.isExternalModuleReference(node.moduleReference) &&
      node.moduleReference.expression &&
      ts.isStringLiteralLike(node.moduleReference.expression)
    ) {
      staticSpecifiers.push(node.moduleReference.expression.text);
    } else if (
      ts.isCallExpression(node) &&
      node.expression.kind === ts.SyntaxKind.ImportKeyword
    ) {
      const firstArg = node.arguments[0];
      if (firstArg) {
        if (ts.isStringLiteralLike(firstArg)) {
          dynamicSpecifiers.push(firstArg.text);
        } else {
          dynamicExpressions.push(firstArg.getText(sf));
        }
      }
    }
    ts.forEachChild(node, visit);
  }

  visit(sf);
  return { staticSpecifiers, dynamicSpecifiers, dynamicExpressions };
}

describe("Cardo UI engineering guardrails", () => {
  const srcFiles = walkFiles(SRC_ROOT);
  const testFiles = walkFiles(TEST_ROOT);
  const cssFiles = srcFiles.filter((f) => f.endsWith(".css"));
  const viewFiles = walkFiles(VIEWS_DIR).filter((f) => f.endsWith(".tsx"));
  const indexHtmlPath = path.join(WEB_ROOT, "index.html");
  const indexHtml = fs.readFileSync(indexHtmlPath, "utf8");

  it("enforces strictly 4 top-level desktop views", () => {
    const names = viewFiles.map((f) => path.basename(f));
    expect(names).toEqual([
      "AiConnectView.tsx",
      "HubView.tsx",
      "LogsView.tsx",
      "NetworkView.tsx",
    ]);
  });

  it("requires every view to declare a top '解决什么问题' header comment and zero cross-view imports (AST-verified)", () => {
    const viewBasenames = viewFiles.map((f) => path.basename(f, ".tsx"));

    // Verify AST extractor catches multi-line static imports, re-exports, dynamic
    // imports, and preceding string literals containing "from ".
    const probeSample = [
      'export const msg = "loaded from ";',
      'import {\n  HubView,\n} from "./HubView.tsx";',
      'export { LogsView } from "./LogsView.tsx";',
      'const lazy = () => import("./NetworkView.tsx");',
      'const dyn = (name: string) => import("./" + name);',
    ].join("\n");
    const probeParsed = extractModuleSpecifiers(probeSample);
    expect(probeParsed.staticSpecifiers).toEqual([
      "./HubView.tsx",
      "./LogsView.tsx",
    ]);
    expect(probeParsed.dynamicSpecifiers).toEqual(["./NetworkView.tsx"]);
    expect(probeParsed.dynamicExpressions).toEqual(['"./" + name']);

    for (const file of viewFiles) {
      const content = fs.readFileSync(file, "utf8");
      const headerSlice = content.slice(0, 420);
      expect(
        headerSlice.includes("解决什么问题"),
        `${path.basename(file)} must start with a doc comment answering 「我在解决什么问题？」`,
      ).toBe(true);

      const selfName = path.basename(file, ".tsx");
      const { staticSpecifiers, dynamicSpecifiers, dynamicExpressions } =
        extractModuleSpecifiers(content, path.basename(file));

      for (const spec of [...staticSpecifiers, ...dynamicSpecifiers]) {
        for (const other of viewBasenames) {
          if (other === selfName) continue;
          expect(
            spec.includes(other),
            `${selfName} must NOT directly or dynamically import sibling view ${other} (saw ${spec})`,
          ).toBe(false);
        }
        expect(
          /(?:\.\/|\/views\/)[A-Za-z]+View\b/.test(spec),
          `${selfName} must NOT import another view via relative/views path (saw ${spec})`,
        ).toBe(false);
      }

      for (const expr of [...dynamicSpecifiers, ...dynamicExpressions]) {
        expect(
          /(?:^\.\.?\/|["'`]\.\.?\/|\/views\/)/.test(expr),
          `${selfName} must NOT dynamically import sibling/view modules (saw import(${expr}))`,
        ).toBe(false);
      }
    }
  });

  it("forbids broad all-property transitions everywhere and requires reduced-motion & tabular-nums", () => {
    const forbiddenTransitionRe = /transition(?:-property)?\s*:[^;]*\ball\b/i;

    // Self-verify regex catches shorthand, reordered shorthand, and transition-property.
    expect(forbiddenTransitionRe.test("transition: all 140ms ease;")).toBe(true);
    expect(forbiddenTransitionRe.test("transition: 140ms all ease;")).toBe(true);
    expect(forbiddenTransitionRe.test("transition-property: all;")).toBe(true);
    expect(
      forbiddenTransitionRe.test("transition: color var(--dur-fast) ease;"),
    ).toBe(false);

    for (const file of [...srcFiles, indexHtmlPath]) {
      const raw = fs.readFileSync(file, "utf8");
      const content = file.endsWith(".css") ? stripCssComments(raw) : raw;
      expect(
        forbiddenTransitionRe.test(content),
        `Forbidden broad transition found in ${path.relative(WEB_ROOT, file)}`,
      ).toBe(false);
    }

    const combinedCss = cssFiles
      .map((f) => fs.readFileSync(f, "utf8"))
      .join("\n");
    expect(combinedCss).toContain("prefers-reduced-motion: reduce");
    expect(combinedCss).toContain("font-variant-numeric: tabular-nums");
  });

  it("enforces CSS token hygiene: zero hardcoded colors in app.css, zero undefined/unused tokens, zero dead classes, explicit color-scheme", () => {
    const tokensPath = path.join(SRC_ROOT, "styles", "tokens.css");
    const appCssPath = path.join(SRC_ROOT, "styles", "app.css");
    const stylesDir = path.join(SRC_ROOT, "styles");
    const tokensCss = stripCssComments(fs.readFileSync(tokensPath, "utf8"));
    const rawAppEntry = fs.readFileSync(appCssPath, "utf8");
    const appImports = [...rawAppEntry.matchAll(/@import\s+["']\.\/([^"']+)["']\s*;/g)];
    const appCss = stripCssComments(
      appImports.length > 0
        ? appImports.map((m) => fs.readFileSync(path.join(stylesDir, m[1]!), "utf8")).join("\n")
        : rawAppEntry,
    );

    // Explicit dark & light color-scheme declarations for native controls/scrollbars.
    expect(tokensCss).toMatch(/color-scheme\s*:\s*dark\s*;/);
    expect(tokensCss).toMatch(/color-scheme\s*:\s*light\s*;/);

    // Zero hardcoded color literals in app.css (all colors must come from tokens.css).
    const hardcodedColors = [
      ...appCss.matchAll(/#[0-9a-fA-F]{3,8}\b/g),
      ...appCss.matchAll(/\brgba?\s*\(/gi),
      ...appCss.matchAll(/\bhsla?\s*\(/gi),
    ].map((m) => m[0]);
    expect(
      hardcodedColors,
      `Hardcoded color values forbidden in app.css: ${hardcodedColors.join(", ")}`,
    ).toEqual([]);

    // Zero undefined var(--*) and zero unused tokens in tokens.css.
    const definedTokens = new Set<string>();
    for (const match of tokensCss.matchAll(/--([a-z0-9-]+)\s*:/gi)) {
      if (match[1]) definedTokens.add(match[1]);
    }
    const usedTokens = new Set<string>();
    for (const css of [tokensCss, appCss]) {
      for (const match of css.matchAll(/\bvar\(\s*--([a-z0-9-]+)\b/gi)) {
        if (match[1]) usedTokens.add(match[1]);
      }
    }

    const undefinedTokens = [...usedTokens]
      .filter((t) => !definedTokens.has(t))
      .sort();
    expect(
      undefinedTokens,
      `Undefined CSS custom properties: ${undefinedTokens.join(", ")}`,
    ).toEqual([]);

    const unusedTokens = [...definedTokens]
      .filter((t) => !usedTokens.has(t))
      .sort();
    expect(
      unusedTokens,
      `Unused CSS custom properties in tokens.css: ${unusedTokens.join(", ")}`,
    ).toEqual([]);

    // Zero dead class selectors in app.css.
    const declaredClasses = new Set<string>();
    for (const selector of extractCssSelectors(appCss)) {
      for (const match of selector.matchAll(/\.([a-z][a-z0-9-]*)/g)) {
        if (match[1]) declaredClasses.add(match[1]);
      }
    }

    const codeCorpus = [
      ...srcFiles.filter((f) => f.endsWith(".ts") || f.endsWith(".tsx")),
      indexHtmlPath,
    ]
      .map((f) => fs.readFileSync(f, "utf8"))
      .join("\n");

    const dynamicPrefixes = new Set<string>();
    for (const match of codeCorpus.matchAll(/\b([a-z][a-z0-9-]*-)\$\{/g)) {
      if (match[1]) dynamicPrefixes.add(match[1]);
    }

    const deadClasses = [...declaredClasses]
      .filter((cls) => {
        const directRe = new RegExp(`(?<![A-Za-z0-9_-])${cls}(?![A-Za-z0-9_-])`);
        if (directRe.test(codeCorpus)) return false;
        for (const prefix of dynamicPrefixes) {
          if (cls.startsWith(prefix)) {
            const suffix = cls.slice(prefix.length);
            const suffixRe = new RegExp(`["'\`]${suffix}["'\`]`);
            if (suffixRe.test(codeCorpus)) return false;
          }
        }
        return true;
      })
      .sort();

    expect(
      deadClasses,
      `Dead CSS class selectors in app.css: ${deadClasses.join(", ")}`,
    ).toEqual([]);
  });

  it("locks web/package.json runtime dependencies strictly to preact and enforces bundle-size ceiling when dist exists", () => {
    const pkgPath = path.join(WEB_ROOT, "package.json");
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
      dependencies?: Record<string, string>;
    };
    const deps = Object.keys(pkg.dependencies ?? {}).sort();
    expect(deps).toEqual(["preact"]);
    expect(deps).toHaveLength(1);

    const distDir = path.join(WEB_ROOT, "dist");
    const distAssetsDir = path.join(distDir, "assets");
    if (fs.existsSync(distAssetsDir)) {
      const jsFiles = walkFiles(distAssetsDir).filter((f) => f.endsWith(".js"));
      expect(jsFiles.length).toBeGreaterThan(0);

      const entryJsFiles = jsFiles.filter((f) =>
        path.basename(f).startsWith("index-"),
      );
      expect(
        entryJsFiles.length,
        "Expected exactly 1 entry index-*.js chunk in web/dist/assets",
      ).toBe(1);

      let entryJsRaw = 0;
      let entryJsGz = 0;
      for (const file of entryJsFiles) {
        const buf = fs.readFileSync(file);
        entryJsRaw += buf.byteLength;
        entryJsGz += gzipSync(buf, { level: 9 }).byteLength;
      }
      expect(
        entryJsRaw,
        `Built entry JS exceeded 80 kB raw ceiling (${entryJsRaw} B)`,
      ).toBeLessThan(80_000);
      expect(
        entryJsGz,
        `Built entry JS exceeded 28 kB gzip-9 ceiling (${entryJsGz} B)`,
      ).toBeLessThan(28_000);

      const coldFiles = [
        path.join(distDir, "index.html"),
        ...entryJsFiles,
        ...walkFiles(distAssetsDir).filter(
          (f) => path.basename(f).startsWith("index-") && f.endsWith(".css"),
        ),
      ];
      let coldRaw = 0;
      let coldGz = 0;
      for (const file of coldFiles) {
        const buf = fs.readFileSync(file);
        coldRaw += buf.byteLength;
        coldGz += gzipSync(buf, { level: 9 }).byteLength;
      }
      expect(
        coldRaw,
        `Initial cold load (HTML+CSS+entry JS) exceeded 130 kB raw ceiling (${coldRaw} B)`,
      ).toBeLessThan(130_000);
      expect(
        coldGz,
        `Initial cold load (HTML+CSS+entry JS) exceeded 38 kB gzip-9 ceiling (${coldGz} B)`,
      ).toBeLessThan(38_000);

      let totalDistRaw = 0;
      let totalDistGz = 0;
      for (const file of walkFiles(distDir)) {
        const buf = fs.readFileSync(file);
        totalDistRaw += buf.byteLength;
        totalDistGz += gzipSync(buf, { level: 9 }).byteLength;
      }
      expect(
        totalDistRaw,
        `Total web/dist exceeded 165 kB raw ceiling (${totalDistRaw} B)`,
      ).toBeLessThan(165_000);
      expect(
        totalDistGz,
        `Total web/dist exceeded 50 kB gzip-9 ceiling (${totalDistGz} B)`,
      ).toBeLessThan(50_000);
    }
  });

  it("enforces AI-native semantic contract meta tag and deterministic data-cardo-* view/entity attributes", () => {
    expect(indexHtml).toContain('<meta name="cardo-ui-contract" content="v1" />');

    const appSource = fs.readFileSync(path.join(SRC_ROOT, "App.tsx"), "utf8");
    expect(appSource).toContain("data-cardo-view={page}");
    expect(appSource).toContain("data-cardo-overall={overall}");

    const expectedViewSlugs: Record<string, string> = {
      "HubView.tsx": 'data-cardo-view="hub"',
      "NetworkView.tsx": 'data-cardo-view="network"',
      "AiConnectView.tsx": 'data-cardo-view="ai-connect"',
      "LogsView.tsx": 'data-cardo-view="logs"',
    };

    for (const file of viewFiles) {
      const base = path.basename(file);
      const content = fs.readFileSync(file, "utf8");
      const expectedAttr = expectedViewSlugs[base];
      expect(
        expectedAttr && content.includes(expectedAttr),
        `${base} must emit ${expectedAttr ?? "data-cardo-view"}`,
      ).toBe(true);
    }

    const entityCorpus = [
      ...viewFiles,
      path.join(SRC_ROOT, "components", "VirtualLogList.tsx"),
    ]
      .map((f) => fs.readFileSync(f, "utf8"))
      .join("\n");

    const requiredEntities = [
      "service",
      "node",
      "route",
      "exposure",
      "profile",
      "model",
      "plan",
      "log",
      "module",
      "alert",
    ];
    for (const entity of requiredEntities) {
      expect(
        entityCorpus.includes(`data-cardo-entity="${entity}"`),
        `Missing deterministic data-cardo-entity="${entity}" attribute`,
      ).toBe(true);
    }

    const vlogSource = fs.readFileSync(
      path.join(SRC_ROOT, "components", "VirtualLogList.tsx"),
      "utf8",
    );
    expect(vlogSource).toContain("data-cardo-err-class={entry.err_class}");
  });

  it("forbids external CDN/http(s) URLs in index.html and stylesheets, and CDN hosts in TS/TSX", () => {
    const anyRemoteUrlRe = /https?:\/\//i;
    expect(
      anyRemoteUrlRe.test(indexHtml),
      "web/index.html must contain zero external http(s) URLs",
    ).toBe(false);

    for (const cssFile of cssFiles) {
      const content = fs.readFileSync(cssFile, "utf8");
      expect(
        anyRemoteUrlRe.test(content),
        `${path.relative(WEB_ROOT, cssFile)} must contain zero external http(s) URLs`,
      ).toBe(false);
    }

    const cdnHostRe =
      /(fonts\.googleapis\.com|fonts\.gstatic\.com|unpkg\.com|cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com)/i;
    for (const file of srcFiles) {
      const content = fs.readFileSync(file, "utf8");
      expect(
        cdnHostRe.test(content),
        `External CDN host found in ${path.relative(WEB_ROOT, file)}`,
      ).toBe(false);
    }
  });

  it("forbids private tailnet hostnames, raw credential patterns, and leaked emails across web/src, web/test & index.html", () => {
    const privateHostRe = new RegExp(["\\b[a-z0-9-]+", "ts", "net\\b"].join("\\."), "i");
    const secretPatternRe = new RegExp(
      [
        ["ghp_", "[A-Za-z0-9]{20,}"].join(""),
        ["gho_", "[A-Za-z0-9]{20,}"].join(""),
        ["sk-", "[A-Za-z0-9]{20,}"].join(""),
        ["AIza", "[0-9A-Za-z_-]{20,}"].join(""),
        ["BEGIN ", "[A-Z ]*", "PRIVATE KEY"].join(""),
      ].join("|"),
    );
    const emailRe = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;

    for (const file of [...srcFiles, ...testFiles, indexHtmlPath]) {
      const content = fs.readFileSync(file, "utf8");
      const rel = path.relative(WEB_ROOT, file);

      expect(privateHostRe.test(content), `Private tailnet hostname in ${rel}`).toBe(false);
      expect(secretPatternRe.test(content), `Secret-like literal in ${rel}`).toBe(
        false,
      );
      expect(emailRe.test(content), `Email address literal in ${rel}`).toBe(false);
    }
  });
});
