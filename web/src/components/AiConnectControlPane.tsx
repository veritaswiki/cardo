import { planSeverity, planStatusTone } from "./AiConnectPlanDrawer.tsx";
import { DiffIcon, UndoIcon } from "./Icons.tsx";
import { Badge, EmptyState, InlineBanner, MetaText } from "./Primitives.tsx";
import { formatRelativeTime, formatShortSha } from "../lib/format.ts";
import type { ControlPlanSummary } from "../types/cardo.ts";

const PLAN_COLS = ["Plan", "Status", "Diff", "SHA / Time"];

export interface AiConnectControlPaneProps {
  controlMcpPath: string;
  canRollback: boolean;
  recentPlans: ControlPlanSummary[];
  confirmRollback: boolean;
  rollingBack: boolean;
  onOpenPlan: () => void;
  onRequestRollback: () => void;
  onConfirmRollback: () => void;
  onCancelRollback: () => void;
}

export function AiConnectControlPane({
  controlMcpPath,
  canRollback,
  recentPlans,
  confirmRollback,
  rollingBack,
  onOpenPlan,
  onRequestRollback,
  onConfirmRollback,
  onCancelRollback,
}: AiConnectControlPaneProps) {
  return (
    <div class="split-pane">
      <div class="pane-head">
        <div class="cell-inline">
          <h3 class="pane-title">Cardo MCP Control</h3>
          <span class="cell-sub" aria-hidden="true">
            ·
          </span>
          <MetaText tone="muted" mono>
            {controlMcpPath}
          </MetaText>
        </div>
        <div class="section-actions">
          <button
            type="button"
            class="btn btn-sm btn-primary"
            onClick={onOpenPlan}
          >
            <DiffIcon size={13} />
            Plan YAML
          </button>
          <button
            type="button"
            class="btn btn-sm btn-danger"
            disabled={!canRollback || rollingBack}
            onClick={onRequestRollback}
            title={
              canRollback
                ? "Restore previous 0600 backup snapshot"
                : "No backup snapshot available to roll back"
            }
          >
            <UndoIcon size={13} />
            Rollback
          </button>
        </div>
      </div>

      {confirmRollback ? (
        <InlineBanner tone="warn" role="alert">
          <span>Restore the previous 0600 config snapshot and hot-swap?</span>
          <div class="section-actions">
            <button
              type="button"
              class="btn btn-sm btn-danger"
              disabled={rollingBack}
              onClick={onConfirmRollback}
            >
              {rollingBack ? "Restoring..." : "Confirm Rollback"}
            </button>
            <button
              type="button"
              class="btn btn-sm btn-ghost"
              disabled={rollingBack}
              onClick={onCancelRollback}
            >
              Cancel
            </button>
          </div>
        </InlineBanner>
      ) : null}

      {recentPlans.length === 0 ? (
        <EmptyState text="No recent plan/apply transactions recorded." />
      ) : (
        <div class="table-surface">
          <table class="data-table">
            <thead>
              <tr>
                {PLAN_COLS.map((c) => (
                  <th key={c}>{c}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {recentPlans.map((plan) => (
                <tr
                  key={plan.plan_id}
                  data-cardo-entity="plan"
                  data-cardo-id={plan.plan_id}
                  data-cardo-severity={planSeverity(plan.status)}
                >
                  <td data-label="Plan">
                    <div class="cell-stack">
                      <span class="mono num cell-primary">{plan.plan_id}</span>
                      <span class="cell-sub">{plan.summary}</span>
                    </div>
                  </td>
                  <td data-label="Status">
                    <Badge tone={planStatusTone(plan.status)} mono>
                      {plan.status}
                    </Badge>
                  </td>
                  <td class="mono num nowrap" data-label="Diff">
                    +{plan.added_count} ~{plan.changed_count} -
                    {plan.removed_count}
                  </td>
                  <td data-label="SHA / Time">
                    <div class="cell-stack mono">
                      <span>{formatShortSha(plan.config_sha256)}</span>
                      <span class="cell-sub">
                        {formatRelativeTime(plan.created_at)}
                      </span>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
