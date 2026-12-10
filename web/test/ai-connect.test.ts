import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { computeToolPruningMetrics } from "../src/components/AiConnectMcpTable.tsx";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(THIS_DIR, "..");

describe("AiConnectView decomposition and pruning metrics", () => {
  it("computes tool pruning metrics safely across normal and adversarial inputs", () => {
    expect(computeToolPruningMetrics(100, 12)).toEqual({
      reductionPct: 88,
      exposedRatio: 0.12,
    });
    expect(computeToolPruningMetrics(10, 10)).toEqual({
      reductionPct: null,
      exposedRatio: 1,
    });
    expect(computeToolPruningMetrics(10, 25)).toEqual({
      reductionPct: null,
      exposedRatio: 1,
    });
    expect(computeToolPruningMetrics(null, 5)).toEqual({
      reductionPct: null,
      exposedRatio: null,
    });
    expect(computeToolPruningMetrics(0, 0)).toEqual({
      reductionPct: null,
      exposedRatio: null,
    });
    expect(computeToolPruningMetrics(-10, 2)).toEqual({
      reductionPct: null,
      exposedRatio: null,
    });
    expect(computeToolPruningMetrics(10, -1)).toEqual({
      reductionPct: null,
      exposedRatio: null,
    });
    expect(computeToolPruningMetrics(Number.NaN, 3)).toEqual({
      reductionPct: null,
      exposedRatio: null,
    });
    expect(computeToolPruningMetrics(Number.POSITIVE_INFINITY, 3)).toEqual({
      reductionPct: null,
      exposedRatio: null,
    });
  });

  it("keeps AiConnectView and extracted components modular with preserved DOM contracts", () => {
    const files = [
      "src/views/AiConnectView.tsx",
      "src/components/AiConnectMcpTable.tsx",
      "src/components/AiConnectModelsTable.tsx",
      "src/components/AiConnectControlPane.tsx",
    ];
    for (const rel of files) {
      const content = fs.readFileSync(path.join(WEB_ROOT, rel), "utf8");
      const lineCount = content.replace(/\r?\n$/, "").split(/\r?\n/).length;
      expect(lineCount, `${rel} should stay well under 300 LOC`).toBeLessThanOrEqual(300);
    }

    const viewSrc = fs.readFileSync(
      path.join(WEB_ROOT, "src/views/AiConnectView.tsx"),
      "utf8",
    );
    expect(viewSrc).toContain('data-cardo-view="ai-connect"');
    expect(viewSrc).toContain("rollbackCtrlRef.current?.abort()");

    const mcpSrc = fs.readFileSync(
      path.join(WEB_ROOT, "src/components/AiConnectMcpTable.tsx"),
      "utf8",
    );
    expect(mcpSrc).toContain('data-cardo-entity="profile"');

    const modelsSrc = fs.readFileSync(
      path.join(WEB_ROOT, "src/components/AiConnectModelsTable.tsx"),
      "utf8",
    );
    expect(modelsSrc).toContain('data-cardo-entity="model"');

    const controlSrc = fs.readFileSync(
      path.join(WEB_ROOT, "src/components/AiConnectControlPane.tsx"),
      "utf8",
    );
    expect(controlSrc).toContain('data-cardo-entity="plan"');
  });
});
