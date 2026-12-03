import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(THIS_DIR, "..");
const SRC_ROOT = path.join(WEB_ROOT, "src");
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

describe("Cardo UI engineering guardrails", () => {
  const srcFiles = walkFiles(SRC_ROOT);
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

  it("requires every view to declare a top '解决什么问题' header comment and zero cross-view imports", () => {
    const viewBasenames = viewFiles.map((f) => path.basename(f, ".tsx"));

    for (const file of viewFiles) {
      const content = fs.readFileSync(file, "utf8");
      const headerSlice = content.slice(0, 420);
      expect(
        headerSlice.includes("解决什么问题"),
        `${path.basename(file)} must start with a doc comment answering 「我在解决什么问题？」`,
      ).toBe(true);

      const selfName = path.basename(file, ".tsx");
      const importLines = content
        .split("\n")
        .filter((line) => /^\s*import\s/.test(line));

      for (const line of importLines) {
        for (const other of viewBasenames) {
          if (other === selfName) continue;
          expect(
            line.includes(other),
            `${selfName} must NOT directly import sibling view ${other}`,
          ).toBe(false);
        }
        expect(
          /from\s+["']\.\/[A-Za-z]+View/.test(line),
          `${selfName} must NOT import another view via relative path`,
        ).toBe(false);
      }
    }
  });

  it("forbids broad all-property transitions everywhere and requires reduced-motion & tabular-nums", () => {
    const forbiddenTransitionRe = /transition\s*:\s*all\b/i;

    for (const file of [...srcFiles, indexHtmlPath]) {
      const content = fs.readFileSync(file, "utf8");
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

  it("forbids banned domain references, raw credential patterns, and leaked emails across web/src & index.html", () => {
    const bannedDomainRe = new RegExp(["norma", "wiki"].join("\\."), "i");
    const secretPatternRe =
      /(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|BEGIN [A-Z ]*PRIVATE KEY)/;
    const emailRe = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;

    for (const file of [...srcFiles, indexHtmlPath]) {
      const content = fs.readFileSync(file, "utf8");
      const rel = path.relative(WEB_ROOT, file);

      expect(bannedDomainRe.test(content), `Banned domain in ${rel}`).toBe(false);
      expect(secretPatternRe.test(content), `Secret-like literal in ${rel}`).toBe(
        false,
      );
      expect(emailRe.test(content), `Email address literal in ${rel}`).toBe(false);
    }
  });
});
