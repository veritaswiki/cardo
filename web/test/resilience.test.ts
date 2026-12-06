import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { beforeEach, describe, expect, it } from "vitest";
import {
  formatBytes,
  formatContextWindow,
  formatLatencyMs,
  formatPct,
  formatRelativeTime,
  formatShortSha,
  formatUptime,
} from "../src/lib/format.ts";
import {
  getCachedResource,
  invalidateResourceCache,
  prefetchResource,
  shouldPollResource,
} from "../src/lib/useResource.ts";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(THIS_DIR, "..");
const SRC_ROOT = path.join(WEB_ROOT, "src");

function walkTsxFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkTsxFiles(full));
    } else if (entry.isFile() && entry.name.endsWith(".tsx")) {
      results.push(full);
    }
  }
  return results.sort();
}

function unwrapParens(expr: ts.Expression): ts.Expression {
  let cur = expr;
  while (ts.isParenthesizedExpression(cur)) {
    cur = cur.expression;
  }
  return cur;
}

function isJsxNode(expr: ts.Expression): boolean {
  const inner = unwrapParens(expr);
  return (
    ts.isJsxElement(inner) ||
    ts.isJsxSelfClosingElement(inner) ||
    ts.isJsxFragment(inner)
  );
}

function looksNumericOrLengthExpr(expr: ts.Expression): boolean {
  const inner = unwrapParens(expr);
  if (ts.isNumericLiteral(inner)) return true;
  if (
    ts.isPropertyAccessExpression(inner) &&
    inner.name.text === "length"
  ) {
    return true;
  }
  if (
    ts.isIdentifier(inner) &&
    /(?:count|total|size|length|index|num|bytes|ms|secs|pct)$/i.test(inner.text)
  ) {
    return true;
  }
  if (
    ts.isBinaryExpression(inner) &&
    inner.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken
  ) {
    return (
      looksNumericOrLengthExpr(inner.left) ||
      looksNumericOrLengthExpr(inner.right)
    );
  }
  return false;
}

function findJsxNumericAndLeaks(source: string, fileName = "probe.tsx"): string[] {
  const sf = ts.createSourceFile(
    fileName,
    source,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TSX,
  );
  const violations: string[] = [];

  function visit(node: ts.Node) {
    if (
      ts.isJsxExpression(node) &&
      node.expression &&
      (ts.isJsxElement(node.parent) ||
        ts.isJsxFragment(node.parent) ||
        ts.isJsxAttribute(node.parent))
    ) {
      const expr = unwrapParens(node.expression);
      if (
        ts.isBinaryExpression(expr) &&
        expr.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken &&
        (isJsxNode(expr.right) || looksNumericOrLengthExpr(expr.left))
      ) {
        if (looksNumericOrLengthExpr(expr.left)) {
          const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
          violations.push(
            `${fileName}:${line + 1}: ${expr.getText(sf).replace(/\s+/g, " ").slice(0, 100)}`,
          );
        }
      }
    }
    ts.forEachChild(node, visit);
  }

  visit(sf);
  return violations;
}

describe("format.ts finite bounds and edge-case resilience", () => {
  it("guards formatBytes against null, undefined, non-finite, and negative inputs", () => {
    expect(formatBytes(null)).toBe("—");
    expect(formatBytes(undefined)).toBe("—");
    expect(formatBytes(Number.NaN)).toBe("—");
    expect(formatBytes(Number.POSITIVE_INFINITY)).toBe("—");
    expect(formatBytes(Number.NEGATIVE_INFINITY)).toBe("—");
    expect(formatBytes(-1)).toBe("—");
    expect(formatBytes(-1024)).toBe("—");
    expect(formatBytes(-0)).toBe("0 B");
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1024)).toBe("1.0 KiB");
  });

  it("guards formatLatencyMs against null, undefined, non-finite, and negative inputs", () => {
    expect(formatLatencyMs(null)).toBe("—");
    expect(formatLatencyMs(undefined)).toBe("—");
    expect(formatLatencyMs(Number.NaN)).toBe("—");
    expect(formatLatencyMs(Number.POSITIVE_INFINITY)).toBe("—");
    expect(formatLatencyMs(Number.NEGATIVE_INFINITY)).toBe("—");
    expect(formatLatencyMs(-0.5)).toBe("—");
    expect(formatLatencyMs(-100)).toBe("—");
    expect(formatLatencyMs(-0)).toBe("0.0 ms");
    expect(formatLatencyMs(0)).toBe("0.0 ms");
    expect(formatLatencyMs(4.2)).toBe("4.2 ms");
    expect(formatLatencyMs(250)).toBe("250 ms");
    expect(formatLatencyMs(1250)).toBe("1.25 s");
  });

  it("normalizes -0 and non-finite inputs in formatPct", () => {
    expect(formatPct(null)).toBe("—");
    expect(formatPct(undefined)).toBe("—");
    expect(formatPct(Number.NaN)).toBe("—");
    expect(formatPct(Number.POSITIVE_INFINITY)).toBe("—");
    expect(formatPct(Number.NEGATIVE_INFINITY)).toBe("—");
    expect(formatPct(-0)).toBe("0.0%");
    expect(formatPct(-0.01)).toBe("0.0%");
    expect(formatPct(0)).toBe("0.0%");
    expect(formatPct(42.34)).toBe("42.3%");
  });

  it("guards formatUptime against non-finite and negative inputs", () => {
    expect(formatUptime(null)).toBe("—");
    expect(formatUptime(undefined)).toBe("—");
    expect(formatUptime(Number.NaN)).toBe("—");
    expect(formatUptime(Number.POSITIVE_INFINITY)).toBe("—");
    expect(formatUptime(Number.NEGATIVE_INFINITY)).toBe("—");
    expect(formatUptime(-120)).toBe("0m");
    expect(formatUptime(-0)).toBe("0m");
    expect(formatUptime(93600)).toBe("1d 2h");
  });

  it("handles null, undefined, non-finite, non-positive, and fractional values in formatContextWindow", () => {
    expect(formatContextWindow(null)).toBe("—");
    expect(formatContextWindow(undefined)).toBe("—");
    expect(formatContextWindow(Number.NaN)).toBe("—");
    expect(formatContextWindow(Number.POSITIVE_INFINITY)).toBe("—");
    expect(formatContextWindow(Number.NEGATIVE_INFINITY)).toBe("—");
    expect(formatContextWindow(0)).toBe("—");
    expect(formatContextWindow(-0)).toBe("—");
    expect(formatContextWindow(-500)).toBe("—");
    expect(formatContextWindow(512.4)).toBe("512");
    expect(formatContextWindow(512.6)).toBe("513");
    expect(formatContextWindow(128_000)).toBe("128k");
    expect(formatContextWindow(1_500_000)).toBe("1.5M");
  });

  it("trims whitespace and rejects empty strings in formatShortSha", () => {
    expect(formatShortSha(null)).toBe("—");
    expect(formatShortSha(undefined)).toBe("—");
    expect(formatShortSha("")).toBe("—");
    expect(formatShortSha("   \t\n  ")).toBe("—");
    expect(formatShortSha("  0123456789abcdef  ")).toBe("0123456789");
  });

  it("guards formatRelativeTime against invalid timestamps and non-finite nowMs", () => {
    const baseIso = "2026-12-03T14:50:00.000Z";
    const baseMs = Date.parse(baseIso);

    expect(formatRelativeTime("not-a-date", baseMs)).toBe("not-a-date");
    expect(formatRelativeTime(baseIso, Number.NaN)).toBe("—");
    expect(formatRelativeTime(baseIso, Number.POSITIVE_INFINITY)).toBe("—");
    expect(formatRelativeTime(baseIso, Number.NEGATIVE_INFINITY)).toBe("—");
    expect(formatRelativeTime(baseIso, baseMs - 5_000)).toBe("just now");
    expect(formatRelativeTime(baseIso, baseMs + 45_000)).toBe("45s ago");
    expect(formatRelativeTime(baseIso, baseMs + 180_000)).toBe("3m ago");
    expect(formatRelativeTime(baseIso, baseMs + 7_200_000)).toBe("2h ago");
    expect(formatRelativeTime(baseIso, baseMs + 172_800_000)).toBe("2d ago");
  });
});

describe("prefetchResource and invalidateResourceCache race safety", () => {
  beforeEach(() => {
    invalidateResourceCache();
  });

  it("aborts and discards an in-flight prefetch on exact-key invalidation", async () => {
    let observedSignal: AbortSignal | null = null;
    let resolveFetch!: (val: { rev: number }) => void;

    const pending = prefetchResource("cardo:hub", (signal) => {
      observedSignal = signal;
      return new Promise<{ rev: number }>((resolve) => {
        resolveFetch = resolve;
      });
    });

    expect(observedSignal).not.toBeNull();
    expect(observedSignal!.aborted).toBe(false);

    invalidateResourceCache("cardo:hub");
    expect(observedSignal!.aborted).toBe(true);

    // Even if the underlying promise ignores the abort signal and resolves late,
    // it must NOT write stale data into the cache.
    resolveFetch({ rev: 1 });
    expect(await pending).toBeNull();
    expect(getCachedResource("cardo:hub")).toBeNull();
  });

  it("aborts only matching prefix in-flight prefetches on wildcard (*) invalidation", async () => {
    let logsSignalA: AbortSignal | null = null;
    let logsSignalB: AbortSignal | null = null;
    let hubSignal: AbortSignal | null = null;

    let resolveA!: (val: string) => void;
    let resolveB!: (val: string) => void;
    let resolveHub!: (val: string) => void;

    const pA = prefetchResource("cardo:logs:a", (signal) => {
      logsSignalA = signal;
      return new Promise<string>((resolve) => {
        resolveA = resolve;
      });
    });
    const pB = prefetchResource("cardo:logs:b", (signal) => {
      logsSignalB = signal;
      return new Promise<string>((resolve) => {
        resolveB = resolve;
      });
    });
    const pHub = prefetchResource("cardo:hub", (signal) => {
      hubSignal = signal;
      return new Promise<string>((resolve) => {
        resolveHub = resolve;
      });
    });

    invalidateResourceCache("cardo:logs:*");

    expect(logsSignalA!.aborted).toBe(true);
    expect(logsSignalB!.aborted).toBe(true);
    expect(hubSignal!.aborted).toBe(false);

    resolveA("stale-a");
    resolveB("stale-b");
    resolveHub("fresh-hub");

    expect(await pA).toBeNull();
    expect(await pB).toBeNull();
    expect(await pHub).toBe("fresh-hub");

    expect(getCachedResource("cardo:logs:a")).toBeNull();
    expect(getCachedResource("cardo:logs:b")).toBeNull();
    expect(getCachedResource("cardo:hub")?.data).toBe("fresh-hub");
  });

  it("aborts all in-flight prefetches on global invalidation and never poisons cache on failure", async () => {
    let sig1: AbortSignal | null = null;
    let sig2: AbortSignal | null = null;
    let resolve1!: (val: number) => void;
    let resolve2!: (val: number) => void;

    const p1 = prefetchResource("cardo:hub", (signal) => {
      sig1 = signal;
      return new Promise<number>((resolve) => {
        resolve1 = resolve;
      });
    });
    const p2 = prefetchResource("cardo:network", (signal) => {
      sig2 = signal;
      return new Promise<number>((resolve) => {
        resolve2 = resolve;
      });
    });

    invalidateResourceCache();
    expect(sig1!.aborted).toBe(true);
    expect(sig2!.aborted).toBe(true);

    resolve1(1);
    resolve2(2);
    expect(await p1).toBeNull();
    expect(await p2).toBeNull();
    expect(getCachedResource("cardo:hub")).toBeNull();
    expect(getCachedResource("cardo:network")).toBeNull();

    // Failed prefetch does not poison cache and allows subsequent prefetch to succeed.
    const failed = await prefetchResource("cardo:retry", async () => {
      throw new Error("transient failure");
    });
    expect(failed).toBeNull();
    expect(getCachedResource("cardo:retry")).toBeNull();

    const recovered = await prefetchResource("cardo:retry", async () => ({
      ok: true,
    }));
    expect(recovered).toEqual({ ok: true });
    expect(getCachedResource("cardo:retry")?.data).toEqual({ ok: true });
  });
});

describe("shouldPollResource offline and visibility boundary truth table", () => {
  it("allows polling only when enabled, finite positive interval, visible, and online", () => {
    expect(
      shouldPollResource({
        pollEnabled: true,
        pollIntervalMs: 5000,
        visibilityState: "visible",
        online: true,
      }),
    ).toBe(true);

    expect(
      shouldPollResource({
        pollEnabled: true,
        pollIntervalMs: 5000,
        visibilityState: "visible",
        online: false,
      }),
    ).toBe(false);

    expect(
      shouldPollResource({
        pollEnabled: true,
        pollIntervalMs: 5000,
        visibilityState: "hidden",
        online: true,
      }),
    ).toBe(false);

    expect(
      shouldPollResource({
        pollEnabled: false,
        pollIntervalMs: 5000,
        visibilityState: "visible",
        online: true,
      }),
    ).toBe(false);

    for (const badInterval of [
      undefined,
      0,
      -1,
      -5000,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
    ]) {
      expect(
        shouldPollResource({
          pollEnabled: true,
          pollIntervalMs: badInterval,
          visibilityState: "visible",
          online: true,
        }),
      ).toBe(false);
    }
  });
});

describe("JSX conditional rendering hygiene across web/src/**/*.tsx", () => {
  it("ensures zero numeric or .length && leakage patterns exist in JSX", () => {
    // Self-verify the AST scanner catches leaking patterns and allows safe ternaries.
    const probeSample = `
      function Probe({ items, count }: { items: string[]; count: number }) {
        return (
          <div>
            {items.length && <span>leak</span>}
            {count && <span>leak2</span>}
            {items.length > 0 ? <span>safe</span> : null}
            {count > 0 ? <span>safe2</span> : null}
          </div>
        );
      }
    `;
    const probeHits = findJsxNumericAndLeaks(probeSample, "probe.tsx");
    expect(probeHits).toHaveLength(2);

    const tsxFiles = walkTsxFiles(SRC_ROOT);
    expect(tsxFiles.length).toBeGreaterThan(0);

    const allViolations: string[] = [];
    for (const file of tsxFiles) {
      const rel = path.relative(WEB_ROOT, file);
      const source = fs.readFileSync(file, "utf8");
      allViolations.push(...findJsxNumericAndLeaks(source, rel));
    }

    expect(
      allViolations,
      `JSX numeric/.length && leakage found:\n${allViolations.join("\n")}`,
    ).toEqual([]);
  });
});
