import { formatDiffValue, formatShortSha } from "../lib/format.ts";
import type { ApplyReceipt, Severity } from "../types/cardo.ts";

export const SAMPLE_PLAN_PLACEHOLDER = `# Paste proposed cardo.yaml to run schema, conflict, and diff dry-run
version: 1
server:
  bind_host: "127.0.0.1"
  port: 18080
`;

export interface PlanDiffInput {
  added: ReadonlyArray<{ path: string; value?: unknown }>;
  changed: ReadonlyArray<{ path: string; before?: unknown; after?: unknown }>;
  removed: ReadonlyArray<{ path: string; value?: unknown }>;
}

export interface PlanDiffRow {
  k: string;
  cls: "diff-add" | "diff-chg" | "diff-rem";
  sign: "+" | "~" | "-";
  text: string;
}

export function isApplyReceipt(value: unknown): value is ApplyReceipt {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const c = value as Record<string, unknown>;
  return (
    typeof c.plan_id === "string" &&
    typeof c.applied_at === "string" &&
    typeof c.old_sha256 === "string" &&
    typeof c.new_sha256 === "string" &&
    typeof c.rolled_back_on_error === "boolean"
  );
}

export function planStatusTone(status: string): "ok" | "accent" | "warn" | "muted" {
  if (status === "applied") return "ok";
  if (status === "pending") return "accent";
  return status === "expired" ? "warn" : "muted";
}

export function planSeverity(status: string): Severity {
  return status === "applied" ? "ok" : status === "expired" ? "warn" : "unknown";
}

export function buildPlanDiffRows(diff: PlanDiffInput | null | undefined): PlanDiffRow[] {
  if (!diff) return [];
  return [
    ...diff.added.map((e, i): PlanDiffRow => ({
      k: `a-${i}`,
      cls: "diff-add",
      sign: "+",
      text: `${e.path} = ${formatDiffValue(e.value)}`,
    })),
    ...diff.changed.map((c, i): PlanDiffRow => ({
      k: `c-${i}`,
      cls: "diff-chg",
      sign: "~",
      text: `${c.path}: ${formatDiffValue(c.before)} → ${formatDiffValue(c.after)}`,
    })),
    ...diff.removed.map((e, i): PlanDiffRow => ({
      k: `r-${i}`,
      cls: "diff-rem",
      sign: "-",
      text: `${e.path} = ${formatDiffValue(e.value)}`,
    })),
  ];
}

export function formatApplyBannerText(
  receipt: Pick<ApplyReceipt, "plan_id" | "old_sha256" | "new_sha256" | "rolled_back_on_error">,
): string {
  return receipt.rolled_back_on_error
    ? `Self-check failed; auto-rolled back ${receipt.plan_id} (${formatShortSha(receipt.old_sha256)})`
    : `Applied ${receipt.plan_id} (${formatShortSha(receipt.old_sha256)} → ${formatShortSha(receipt.new_sha256)})`;
}
