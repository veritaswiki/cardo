import { describe, expect, it } from "vitest";
import {
  buildPlanDiffRows,
  formatApplyBannerText,
  isApplyReceipt,
  planSeverity,
  planStatusTone,
} from "../src/components/AiConnectPlanDrawerModel.ts";
import { formatDiffValue, formatShortSha } from "../src/lib/format.ts";

const VALID_RECEIPT = {
  plan_id: "plan-001",
  applied_at: "2026-12-10T15:00:00Z",
  old_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  new_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  rolled_back_on_error: false,
};

describe("planStatusTone", () => {
  it("maps known statuses to expected tones", () => {
    expect(planStatusTone("applied")).toBe("ok");
    expect(planStatusTone("pending")).toBe("accent");
    expect(planStatusTone("expired")).toBe("warn");
  });

  it("falls back to muted for unknown, empty, or differently cased statuses", () => {
    expect(planStatusTone("failed")).toBe("muted");
    expect(planStatusTone("")).toBe("muted");
    expect(planStatusTone("APPLIED")).toBe("muted");
    expect(planStatusTone("Pending")).toBe("muted");
  });
});

describe("planSeverity", () => {
  it("maps applied and expired and defaults other statuses to unknown", () => {
    expect(planSeverity("applied")).toBe("ok");
    expect(planSeverity("expired")).toBe("warn");
    expect(planSeverity("pending")).toBe("unknown");
    expect(planSeverity("failed")).toBe("unknown");
    expect(planSeverity("")).toBe("unknown");
    expect(planSeverity("APPLIED")).toBe("unknown");
  });
});

describe("isApplyReceipt", () => {
  it("accepts valid receipts with false or true rollback flag and extra fields", () => {
    expect(isApplyReceipt(VALID_RECEIPT)).toBe(true);
    expect(isApplyReceipt({ ...VALID_RECEIPT, rolled_back_on_error: true })).toBe(true);
    expect(isApplyReceipt({ ...VALID_RECEIPT, extra_field: 42, nested: { ok: true } })).toBe(true);
  });

  it("rejects null, undefined, primitives, and arrays", () => {
    expect(isApplyReceipt(null)).toBe(false);
    expect(isApplyReceipt(undefined)).toBe(false);
    expect(isApplyReceipt("plan-001")).toBe(false);
    expect(isApplyReceipt(123)).toBe(false);
    expect(isApplyReceipt(true)).toBe(false);
    expect(isApplyReceipt(Symbol("receipt"))).toBe(false);
    expect(isApplyReceipt([])).toBe(false);
    expect(isApplyReceipt(Object.assign([], VALID_RECEIPT))).toBe(false);
  });

  it("rejects objects missing any required field", () => {
    const requiredKeys = [
      "plan_id",
      "applied_at",
      "old_sha256",
      "new_sha256",
      "rolled_back_on_error",
    ] as const;
    for (const key of requiredKeys) {
      const candidate = { ...VALID_RECEIPT } as Record<string, unknown>;
      delete candidate[key];
      expect(isApplyReceipt(candidate)).toBe(false);
    }
  });

  it("rejects objects with wrong field types", () => {
    expect(isApplyReceipt({ ...VALID_RECEIPT, plan_id: 101 })).toBe(false);
    expect(isApplyReceipt({ ...VALID_RECEIPT, applied_at: null })).toBe(false);
    expect(isApplyReceipt({ ...VALID_RECEIPT, old_sha256: {} })).toBe(false);
    expect(isApplyReceipt({ ...VALID_RECEIPT, new_sha256: [] })).toBe(false);
    expect(isApplyReceipt({ ...VALID_RECEIPT, rolled_back_on_error: "false" })).toBe(false);
    expect(isApplyReceipt({ ...VALID_RECEIPT, rolled_back_on_error: 0 })).toBe(false);
  });
});

describe("buildPlanDiffRows", () => {
  it("returns an empty list for null, undefined, or empty diffs", () => {
    expect(buildPlanDiffRows(null)).toEqual([]);
    expect(buildPlanDiffRows(undefined)).toEqual([]);
    expect(buildPlanDiffRows({ added: [], changed: [], removed: [] })).toEqual([]);
  });

  it("orders added, changed, then removed rows with stable keys, classes, and signs", () => {
    const rows = buildPlanDiffRows({
      added: [
        { path: "server.port", value: 18080 },
        { path: "server.tls", value: true },
      ],
      changed: [
        { path: "server.bind_host", before: "127.0.0.1", after: "0.0.0.0" },
      ],
      removed: [
        { path: "legacy.flag", value: "off" },
      ],
    });
    expect(rows).toEqual([
      { k: "a-0", cls: "diff-add", sign: "+", text: `server.port = ${formatDiffValue(18080)}` },
      { k: "a-1", cls: "diff-add", sign: "+", text: `server.tls = ${formatDiffValue(true)}` },
      {
        k: "c-0",
        cls: "diff-chg",
        sign: "~",
        text: `server.bind_host: ${formatDiffValue("127.0.0.1")} → ${formatDiffValue("0.0.0.0")}`,
      },
      { k: "r-0", cls: "diff-rem", sign: "-", text: `legacy.flag = ${formatDiffValue("off")}` },
    ]);
  });

  it("formats null, undefined, object, array, and special string values deterministically", () => {
    const objVal = { nested: [1, "a:b"] };
    const rows = buildPlanDiffRows({
      added: [
        { path: "a.null", value: null },
        { path: "a.obj", value: objVal },
      ],
      changed: [
        { path: "c.special", before: "", after: "line1\nline2" },
      ],
      removed: [
        { path: "r.undef", value: undefined },
      ],
    });
    expect(rows.map((r) => r.text)).toEqual([
      `a.null = ${formatDiffValue(null)}`,
      `a.obj = ${formatDiffValue(objVal)}`,
      `c.special: ${formatDiffValue("")} → ${formatDiffValue("line1\nline2")}`,
      `r.undef = ${formatDiffValue(undefined)}`,
    ]);
  });
});

describe("formatApplyBannerText", () => {
  it("formats successful apply banner with old and new short SHAs", () => {
    expect(formatApplyBannerText(VALID_RECEIPT)).toBe(
      `Applied plan-001 (${formatShortSha(VALID_RECEIPT.old_sha256)} → ${formatShortSha(VALID_RECEIPT.new_sha256)})`,
    );
  });

  it("formats auto-rollback banner with only the old short SHA", () => {
    const rolledBack = { ...VALID_RECEIPT, rolled_back_on_error: true };
    const text = formatApplyBannerText(rolledBack);
    expect(text).toBe(
      `Self-check failed; auto-rolled back plan-001 (${formatShortSha(rolledBack.old_sha256)})`,
    );
    expect(text).not.toContain("→");
  });
});
