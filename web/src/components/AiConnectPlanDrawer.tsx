import { useEffect, useRef, useState } from "preact/hooks";
import { CardoApiError, postControlApply, postControlPlan } from "../api/client.ts";
import { formatShortSha } from "../lib/format.ts";
import { invalidateResourceCache } from "../lib/useResource.ts";
import type { ApplyReceipt, PlanReceipt } from "../types/cardo.ts";
import {
  SAMPLE_PLAN_PLACEHOLDER,
  buildPlanDiffRows,
  formatApplyBannerText,
  isApplyReceipt,
  planSeverity,
  planStatusTone,
} from "./AiConnectPlanDrawerModel.ts";
import { Drawer } from "./Drawer.tsx";
import { DiffIcon } from "./Icons.tsx";
import { Badge, EmptyState, InlineBanner, InlineErrorBanner, SectionHeader } from "./Primitives.tsx";

export { planSeverity, planStatusTone };

function MessageBanner(props: {
  items: string[];
  tone: "crit" | "warn";
  role: "alert" | "status";
  prefix?: string;
}) {
  if (props.items.length === 0) return null;
  const prefix = props.prefix ?? "";
  return (
    <InlineBanner tone={props.tone} role={props.role}>
      <div class="cell-stack">
        {props.items.map((msg, idx) => (
          <span key={idx} class="mono">{prefix}{msg}</span>
        ))}
      </div>
    </InlineBanner>
  );
}

export function PlanDiffDrawer({ onClose, onApplied }: { onClose: () => void; onApplied: (receipt: ApplyReceipt) => void }) {
  const [yamlText, setYamlText] = useState("");
  const [pendingOp, setPendingOp] = useState<"plan" | "apply" | null>(null);
  const [drawerError, setDrawerError] = useState<string | null>(null);
  const [planReceipt, setPlanReceipt] = useState<PlanReceipt | null>(null);
  const [applyReceipt, setApplyReceipt] = useState<ApplyReceipt | null>(null);
  const mountedRef = useRef<boolean>(false);
  const activeCtrlRef = useRef<AbortController | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      activeCtrlRef.current?.abort();
      activeCtrlRef.current = null;
    };
  }, []);

  async function runOp<T>(
    op: "plan" | "apply",
    task: (signal: AbortSignal) => Promise<T>,
    onSuccess: (res: T) => void,
    onError: (err: unknown) => void,
  ) {
    if (activeCtrlRef.current) return;
    const ctrl = new AbortController();
    activeCtrlRef.current = ctrl;
    setPendingOp(op);
    setDrawerError(null);
    const isStale = () => !mountedRef.current || ctrl.signal.aborted || activeCtrlRef.current !== ctrl;
    try {
      const res = await task(ctrl.signal);
      if (!isStale()) onSuccess(res);
    } catch (err) {
      if (!isStale()) onError(err);
    } finally {
      if (activeCtrlRef.current === ctrl) {
        activeCtrlRef.current = null;
        if (mountedRef.current) setPendingOp(null);
      }
    }
  }

  function finishApply(receipt: ApplyReceipt) {
    setApplyReceipt(receipt);
    invalidateResourceCache();
    onApplied(receipt);
  }

  async function handlePlan() {
    if (activeCtrlRef.current) return;
    if (!yamlText.trim()) {
      setDrawerError("Provide YAML configuration content before running a dry-run plan.");
      return;
    }
    setApplyReceipt(null);
    await runOp(
      "plan",
      (signal) => postControlPlan(yamlText, signal),
      (res) => setPlanReceipt(res.data),
      (err) => {
        setPlanReceipt(null);
        setDrawerError(err instanceof Error ? err.message : "Plan dry-run failed");
      },
    );
  }

  async function handleApply() {
    if (activeCtrlRef.current || !planReceipt || !planReceipt.diff.valid) return;
    const planId = planReceipt.plan_id;
    await runOp(
      "apply",
      (signal) => postControlApply(planId, signal),
      (res) => finishApply(res.data),
      (err) => {
        if (err instanceof CardoApiError && isApplyReceipt(err.data)) {
          setDrawerError(err.message);
          finishApply(err.data);
        } else {
          setDrawerError(err instanceof Error ? err.message : "Apply plan failed");
        }
      },
    );
  }

  const planning = pendingOp === "plan";
  const applying = pendingOp === "apply";
  const diffRows = buildPlanDiffRows(planReceipt?.diff);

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
        <InlineBanner tone={applyReceipt.rolled_back_on_error ? "warn" : "ok"} role="status">
          <span class="mono num">{formatApplyBannerText(applyReceipt)}</span>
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
          <button type="button" class="btn btn-primary" onClick={() => void handlePlan()} disabled={planning || applying}>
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
            badge={<Badge tone={planReceipt.diff.valid ? "ok" : "crit"}>{planReceipt.diff.valid ? "Valid" : "Blocked"}</Badge>}
            actions={
              <span class="cell-sub mono num">
                {formatShortSha(planReceipt.diff.old_sha256)} → {formatShortSha(planReceipt.proposed_sha256)}
              </span>
            }
          />
          <MessageBanner items={planReceipt.diff.errors} tone="crit" role="alert" />
          <MessageBanner items={planReceipt.diff.warnings} tone="warn" role="status" prefix="Warning: " />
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
