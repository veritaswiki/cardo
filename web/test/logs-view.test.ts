import { describe, expect, it } from "vitest";
import {
  STREAM_KIND_OPTIONS,
  VALID_STREAM_KINDS,
  buildLogQueryParams,
  buildLogsCacheKey,
  formatMatchedCount,
  hasActiveLogFilters,
} from "../src/lib/logsQuery.ts";

describe("logsQuery helpers", () => {
  it("exposes all 5 canonical stream kinds", () => {
    expect(STREAM_KIND_OPTIONS).toHaveLength(5);
    expect(VALID_STREAM_KINDS.size).toBe(5);
    for (const opt of STREAM_KIND_OPTIONS) {
      expect(VALID_STREAM_KINDS.has(opt.value)).toBe(true);
    }
  });

  it("builds valid query params and ignores malformed kind or blank source filters", () => {
    expect(buildLogQueryParams("all", false, "   ")).toEqual({
      only_errors: false,
      keyword: undefined,
      limit: 200,
    });

    expect(buildLogQueryParams("kind:gateway_pulse", true, "  timeout  ", 50)).toEqual({
      only_errors: true,
      keyword: "timeout",
      kind: "gateway_pulse",
      limit: 50,
    });

    expect(buildLogQueryParams("kind:", false, "")).toEqual({
      only_errors: false,
      keyword: undefined,
      limit: 200,
    });

    expect(buildLogQueryParams("kind:unknown_kind", false, "")).toEqual({
      only_errors: false,
      keyword: undefined,
      limit: 200,
    });

    expect(buildLogQueryParams("source:probe:edge-01", false, "req-7")).toEqual({
      only_errors: false,
      keyword: "req-7",
      source: "probe:edge-01",
      limit: 200,
    });

    expect(buildLogQueryParams("source:   ", false, "")).toEqual({
      only_errors: false,
      keyword: undefined,
      limit: 200,
    });
  });

  it("clamps invalid, negative, NaN, and oversized limits safely", () => {
    expect(buildLogQueryParams("all", false, "", 0).limit).toBe(200);
    expect(buildLogQueryParams("all", false, "", -10).limit).toBe(200);
    expect(buildLogQueryParams("all", false, "", Number.NaN).limit).toBe(200);
    expect(buildLogQueryParams("all", false, "", Number.POSITIVE_INFINITY).limit).toBe(200);
    expect(buildLogQueryParams("all", false, "", 99999).limit).toBe(1000);
    expect(buildLogQueryParams("all", false, "", 42.9).limit).toBe(42);
  });

  it("produces deterministic cache keys with trimmed keyword and error flag separation", () => {
    const k1 = buildLogsCacheKey("all", false, "  err  ");
    const k2 = buildLogsCacheKey("all", false, "err");
    const k3 = buildLogsCacheKey("all", true, "err");
    const k4 = buildLogsCacheKey("source:probe:edge-01", false, "err");
    expect(k1).toBe(k2);
    expect(k1).not.toBe(k3);
    expect(k1).not.toBe(k4);
  });

  it("formats matched counts for null, exact, and truncated responses", () => {
    expect(formatMatchedCount(0, null)).toBeUndefined();
    expect(formatMatchedCount(0, undefined)).toBeUndefined();
    expect(formatMatchedCount(0, { total_matched: 0, truncated: false })).toBe(
      "0 / 0 matched",
    );
    expect(formatMatchedCount(25, { total_matched: 25, truncated: false })).toBe(
      "25 / 25 matched",
    );
    expect(formatMatchedCount(200, { total_matched: 512, truncated: true })).toBe(
      "200 / 512 matched (truncated)",
    );
  });

  it("detects active filters while treating whitespace-only keywords as inactive", () => {
    expect(hasActiveLogFilters("all", false, "")).toBe(false);
    expect(hasActiveLogFilters("all", false, "   \t  ")).toBe(false);
    expect(hasActiveLogFilters("kind:probe_log", false, "")).toBe(true);
    expect(hasActiveLogFilters("all", true, "")).toBe(true);
    expect(hasActiveLogFilters("all", false, "timeout")).toBe(true);
  });
});
