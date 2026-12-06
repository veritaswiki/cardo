/**
 * Cardo MCP dry-run Plan & Apply Diff Drawer extracted from AiConnectView.
 */

import { useEffect, useRef, useState } from "preact/hooks";
import {
  CardoApiError,
  postControlApply,
  postControlPlan,
} from "../api/client.ts";
import { Drawer } from "./Drawer.tsx";
import { DiffIcon } from "./Icons.tsx";
import {
  Badge,
  EmptyState,
  InlineBanner,
  InlineErrorBanner,
  SectionHeader,
} from "./Primitives.tsx";
import { formatDiffValue, formatShortSha } from "../lib/format.ts";
import { invalidateResourceCache } from "../lib/useResource.ts";
import type {
  ApplyReceipt,
  PlanReceipt,
  Severity,
} from "../types/cardo.ts";

const SAMPLE_PLAN_PLACEHOLDER = `# Paste proposed cardo.yaml to run schema, conflict, and diff dry-run
version: 1
server:
  bind_host: "127.0.0.1"
  port: 18080
`;


function isApplyReceipt(value: unknown): value is ApplyReceipt {
  if (typeof value !== "object" || value === null) return false;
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

export function PlanDiffDrawer({
  onClose,
  onApplied,
}: {
  onClose: () => void;
  onApplied: (receipt: ApplyReceipt) => void;
}) {
  const [yamlText, setYamlText] = useState("");
  const [planning, setPlanning] = useState(false);
  const [applying, setApplying] = useState(false);
  const [drawerError, setDrawerError] = useState<string | null>(null);
  const [planReceipt, setPlanReceipt] = useState<PlanReceipt | null>(null);
  const [applyReceipt, setApplyReceipt] = useState<ApplyReceipt | null>(null);

  const mountedRef = useRef<boolean>(false);
  const planCtrlRef = useRef<AbortController | null>(null);
  const applyCtrlRef = useRef<AbortController | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      planCtrlRef.current?.abort();
      planCtrlRef.current = null;
      applyCtrlRef.current?.abort();
      applyCtrlRef.current = null;
    };
  }, []);

  async function handlePlan() {
    if (planCtrlRef.current || applyCtrlRef.current) return;
    if (!yamlText.trim()) {
      setDrawerError("Provide YAML configuration content before running a dry-run plan.");
      return;
    }
    const ctrl = new AbortController();
    planCtrlRef.current = ctrl;
    setPlanning(true);
    setDrawerError(null);
    setApplyReceipt(null);
    try {
      const res = await postControlPlan(yamlText, ctrl.signal);
      if (
        !mountedRef.current ||
        ctrl.signal.aborted ||
        planCtrlRef.current !== ctrl
      ) {
        return;
      }
      setPlanReceipt(res.data);
    } catch (err) {
      if (
        !mountedRef.current ||
        ctrl.signal.aborted ||
        planCtrlRef.current !== ctrl
      ) {
        return;
      }
      setPlanReceipt(null);
      setDrawerError(err instanceof Error ? err.message : "Plan dry-run failed");
    } finally {
      if (planCtrlRef.current === ctrl) {
        planCtrlRef.current = null;
        if (mountedRef.current) {
          setPlanning(false);
        }
      }
    }
  }

  async function handleApply() {
    if (applyCtrlRef.current || planCtrlRef.current) return;
    if (!planReceipt || !planReceipt.diff.valid) return;
    const ctrl = new AbortController();
    applyCtrlRef.current = ctrl;
    setApplying(true);
    setDrawerError(null);
    try {
      const res = await postControlApply(planReceipt.plan_id, ctrl.signal);
      if (
        !mountedRef.current ||
        ctrl.signal.aborted ||
        applyCtrlRef.current !== ctrl
      ) {
        return;
      }
      setApplyReceipt(res.data);
      invalidateResourceCache();
      onApplied(res.data);
    } catch (err) {
      if (
        !mountedRef.current ||
        ctrl.signal.aborted ||
        applyCtrlRef.current !== ctrl
      ) {
        return;
      }
      if (err instanceof CardoApiError && isApplyReceipt(err.data)) {
        setApplyReceipt(err.data);
        setDrawerError(err.message);
        invalidateResourceCache();
        onApplied(err.data);
      } else {
        setDrawerError(err instanceof Error ? err.message : "Apply plan failed");
      }
    } finally {
      if (applyCtrlRef.current === ctrl) {
        applyCtrlRef.current = null;
        if (mountedRef.current) {
          setApplying(false);
        }
      }
    }
  }

  const diffRows = planReceipt
    ? [
        ...planReceipt.diff.added.map((e, i) => ({
          k: `a-${i}`,
          cls: "diff-add",
          sign: "+",
          text: `${e.path} = ${formatDiffValue(e.value)}`,
        })),
        ...planReceipt.diff.changed.map((c, i) => ({
          k: `c-${i}`,
          cls: "diff-chg",
          sign: "~",
          text: `${c.path}: ${formatDiffValue(c.before)} → ${formatDiffValue(c.after)}`,
        })),
        ...planReceipt.diff.removed.map((e, i) => ({
          k: `r-${i}`,
          cls: "diff-rem",
          sign: "-",
          text: `${e.path} = ${formatDiffValue(e.value)}`,
        })),
      ]
    : [];

  return (
    <Drawer
      title="Declarative Config Plan / Dry-Run"
      subtitle="POST /api/control/plan → review diff → POST /api/control/apply"
      width="wide"
      closeLabel="Close plan drawer"
      entity="plan"
      entityId={planReceipt?.plan_id}
      onClose={onClose}
    >
      {drawerError ? <InlineErrorBanner message={drawerError} /> : null}

      {applyReceipt ? (
        <InlineBanner
          tone={applyReceipt.rolled_back_on_error ? "warn" : "ok"}
          role="status"
        >
          <span class="mono num">
            {applyReceipt.rolled_back_on_error
              ? `Self-check failed; auto-rolled back ${applyReceipt.plan_id} (${formatShortSha(applyReceipt.old_sha256)})`
              : `Applied ${applyReceipt.plan_id} (${formatShortSha(applyReceipt.old_sha256)} → ${formatShortSha(applyReceipt.new_sha256)})`}
          </span>
        </InlineBanner>
      ) : null}

      <section class="section-block">
        <label htmlFor="cardo-plan-yaml" class="section-eyebrow">
          Proposed YAML (zero plaintext secrets; use env: / file: references)
        </label>
        <textarea
          id="cardo-plan-yaml"
          class="yaml-textarea"
          value={yamlText}
          onInput={(e) => setYamlText(e.currentTarget.value)}
          placeholder={SAMPLE_PLAN_PLACEHOLDER}
          spellcheck={false}
        />
        <div class="section-actions">
          <button
            type="button"
            class="btn btn-primary"
            onClick={() => void handlePlan()}
            disabled={planning || applying}
          >
            <DiffIcon size={14} />
            {planning ? "Validating..." : "Run Dry-Run Plan"}
          </button>
          {planReceipt ? (
            <button
              type="button"
              class="btn mono num"
              onClick={() => void handleApply()}
              disabled={!planReceipt.diff.valid || applying || Boolean(applyReceipt)}
            >
              {applying ? "Applying..." : `Apply Plan (${planReceipt.plan_id})`}
            </button>
          ) : null}
        </div>
      </section>

      {planReceipt ? (
        <section class="section-block">
          <SectionHeader
            title="Dry-Run Diff"
            badge={
              <Badge tone={planReceipt.diff.valid ? "ok" : "crit"}>
                {planReceipt.diff.valid ? "Valid" : "Blocked"}
              </Badge>
            }
            actions={
              <span class="cell-sub mono num">
                {formatShortSha(planReceipt.diff.old_sha256)} →{" "}
                {formatShortSha(planReceipt.proposed_sha256)}
              </span>
            }
          />

          {planReceipt.diff.errors.length > 0 ? (
            <InlineBanner tone="crit" role="alert">
              <div class="cell-stack">
                {planReceipt.diff.errors.map((e, idx) => (
                  <span key={idx} class="mono">
                    {e}
                  </span>
                ))}
              </div>
            </InlineBanner>
          ) : null}

          {planReceipt.diff.warnings.length > 0 ? (
            <InlineBanner tone="warn" role="status">
              <div class="cell-stack">
                {planReceipt.diff.warnings.map((w, idx) => (
                  <span key={idx} class="mono">
                    Warning: {w}
                  </span>
                ))}
              </div>
            </InlineBanner>
          ) : null}

          {diffRows.length === 0 ? (
            <EmptyState text="No structural diff between active configuration and proposed YAML." />
          ) : (
            <div class="diff-list">
              {diffRows.map((row) => (
                <div key={row.k} class={`diff-row ${row.cls}`}>
                  <span class="diff-sign">{row.sign}</span>
                  <span>{row.text}</span>
                </div>
              ))}
            </div>
          )}
        </section>
      ) : null}
    </Drawer>
  );
}


export { PlanDiffDrawer as AiConnectPlanDrawer };
