/**
 * 我在解决什么问题？
 * 防止任意 Agent 接入时发生 100+ MCP 工具面爆炸、坏请求头（如 x-nmem-space-protocol）打挂链路，
 * 或上游模型变更触发 404 雪崩；同时提供 30 秒脱敏接入片段与可 Dry-Run / 回滚的 Cardo MCP 控制面。
 */

import { useEffect, useRef, useState } from "preact/hooks";
import {
  CACHE_KEYS,
  fetchAiConnect,
  postControlRollback,
} from "../api/client.ts";
import { AiConnectPlanDrawer, planSeverity, planStatusTone } from "../components/AiConnectPlanDrawer.tsx";
import { AiConnectSnippetsPane } from "../components/AiConnectSnippetsPane.tsx";
import { DiffIcon, LockIcon, UndoIcon } from "../components/Icons.tsx";
import {
  Badge,
  EmptyState,
  InlineBanner,
  InlineErrorBanner,
  MetaText,
  MicroBar,
  SectionHeader,
  StatusDot,
  ViewSkeleton,
} from "../components/Primitives.tsx";
import {
  formatBytes,
  formatContextWindow,
  formatRelativeTime,
  formatShortSha,
  healthTone,
} from "../lib/format.ts";
import { useCopyFeedback } from "../lib/useCopyFeedback.ts";
import { invalidateResourceCache, useResource } from "../lib/useResource.ts";
import type {
  AiConnectSnapshot,
  RollbackReceipt,
} from "../types/cardo.ts";

export interface AiConnectViewProps {
  refreshSeq: number;
}

const MCP_COLS = [
  "Profile & Path",
  "Upstream / Auth",
  "Tool Pruning",
  "Guardrails",
  "Stripped & Injected Headers",
];
const MODEL_COLS = [
  "Logical Alias",
  "Upstream Target",
  "Context / Max Out",
  "Effort Policy",
  "Rate & Budget",
  "Phase Note",
];
const PLAN_COLS = ["Plan", "Status", "Diff", "SHA / Time"];


export function AiConnectView({ refreshSeq }: AiConnectViewProps) {
  const [activeClient, setActiveClient] = useState<string>("");
  const [planOpen, setPlanOpen] = useState(false);
  const [confirmRollback, setConfirmRollback] = useState(false);
  const [rollingBack, setRollingBack] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [controlNotice, setControlNotice] = useState<{
    tone: "ok" | "warn";
    text: string;
  } | null>(null);

  const { copiedKey, copyError, copy, clearCopyError } = useCopyFeedback();

  const {
    data: snapshot,
    loading,
    error,
    reload,
  } = useResource<AiConnectSnapshot>(
    (signal) => fetchAiConnect(signal).then((res) => res.data),
    {
      cacheKey: CACHE_KEYS.aiConnect,
      refreshSeq,
      errorFallback: "Failed to load AI Connect snapshot",
    },
  );

  const mountedRef = useRef<boolean>(false);
  const rollbackCtrlRef = useRef<AbortController | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      rollbackCtrlRef.current?.abort();
      rollbackCtrlRef.current = null;
    };
  }, []);

  async function handleRollback() {
    if (rollbackCtrlRef.current) return;
    const ctrl = new AbortController();
    rollbackCtrlRef.current = ctrl;
    setRollingBack(true);
    setActionError(null);
    try {
      const res = await postControlRollback(ctrl.signal);
      if (
        !mountedRef.current ||
        ctrl.signal.aborted ||
        rollbackCtrlRef.current !== ctrl
      ) {
        return;
      }
      const receipt: RollbackReceipt = res.data;
      setConfirmRollback(false);
      setControlNotice({
        tone: "ok",
        text: `Rolled back to ${formatShortSha(receipt.restored_sha256)} (${receipt.restored_from})`,
      });
      invalidateResourceCache();
      reload();
    } catch (err) {
      if (
        !mountedRef.current ||
        ctrl.signal.aborted ||
        rollbackCtrlRef.current !== ctrl
      ) {
        return;
      }
      setActionError(err instanceof Error ? err.message : "Rollback failed");
    } finally {
      if (rollbackCtrlRef.current === ctrl) {
        rollbackCtrlRef.current = null;
        if (mountedRef.current) {
          setRollingBack(false);
        }
      }
    }
  }

  if (error && !snapshot) {
    return (
      <div class="view-stack" data-cardo-view="ai-connect">
        <InlineErrorBanner message={error} onRetry={reload} />
      </div>
    );
  }

  if (!snapshot) {
    return (
      <div class="view-stack" data-cardo-view="ai-connect">
        {loading ? (
          <ViewSkeleton variant="ai-connect" />
        ) : (
          <EmptyState
            text="No AI Connect snapshot available."
            actionLabel="Retry"
            onAction={reload}
          />
        )}
      </div>
    );
  }

  const activeSnippet =
    snapshot.client_snippets.find((s) => s.client === activeClient) ??
    snapshot.client_snippets[0] ??
    null;

  return (
    <div class="view-stack" data-cardo-view="ai-connect">
      {error ? <InlineErrorBanner message={error} onRetry={reload} /> : null}
      {actionError ? (
        <InlineBanner tone="crit" onDismiss={() => setActionError(null)}>
          <span>{actionError}</span>
        </InlineBanner>
      ) : null}
      {copyError ? (
        <InlineBanner tone="crit" onDismiss={clearCopyError}>
          <span>{copyError}</span>
        </InlineBanner>
      ) : null}
      {controlNotice ? (
        <InlineBanner
          tone={controlNotice.tone}
          onDismiss={() => setControlNotice(null)}
        >
          <span class="mono">{controlNotice.text}</span>
        </InlineBanner>
      ) : null}

      <section class="section-block">
        <SectionHeader
          title="Virtual MCP Policy Gate"
          count={snapshot.mcp_profiles.length}
        />

        {snapshot.mcp_profiles.length === 0 ? (
          <EmptyState text="No virtual MCP profiles configured." />
        ) : (
          <div class="table-surface">
            <table class="data-table">
              <thead>
                <tr>
                  {MCP_COLS.map((c) => (
                    <th key={c}>{c}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {snapshot.mcp_profiles.map((prof) => {
                  const up = prof.upstream_tool_count;
                  const reductionPct =
                    up !== null && up > prof.exposed_tool_count
                      ? Math.round(((up - prof.exposed_tool_count) / up) * 100)
                      : null;
                  const exposedRatio =
                    up !== null && up > 0 ? prof.exposed_tool_count / up : null;
                  const injectedKeys = Object.keys(prof.inject_headers);

                  return (
                    <tr
                      key={prof.id}
                      data-cardo-entity="profile"
                      data-cardo-id={prof.id}
                      data-cardo-health={prof.health}
                    >
                      <td data-label="Profile & Path">
                        <div class="cell-stack">
                          <span class="entity-head">
                            <StatusDot
                              tone={healthTone(prof.health)}
                              label={`Health: ${prof.health}`}
                            />
                            <span class="cell-primary nowrap">{prof.id}</span>
                          </span>
                          <span class="cell-sub mono">{prof.path}</span>
                        </div>
                      </td>
                      <td data-label="Upstream / Auth">
                        <div class="cell-stack">
                          <span class="mono">{prof.upstream_id}</span>
                          <MetaText tone="muted" mono>
                            {prof.auth_scheme}
                          </MetaText>
                        </div>
                      </td>
                      <td data-label="Tool Pruning">
                        <div class="cell-stack">
                          <div class="cell-inline mono num">
                            <span class="cell-primary">
                              {up !== null ? up : "—"} → {prof.exposed_tool_count}
                            </span>
                            {reductionPct !== null ? (
                              <Badge tone="ok" mono>
                                -{reductionPct}%
                              </Badge>
                            ) : null}
                          </div>
                          {exposedRatio !== null ? (
                            <div class="prune-meter">
                              <MicroBar
                                ratio={exposedRatio}
                                tone="ok"
                                label={`Exposed tool ratio ${Math.round(exposedRatio * 100)}%`}
                              />
                            </div>
                          ) : null}
                          <span class="cell-sub mono num nowrap">
                            allow {prof.allow_tools.length} · deny {prof.deny_tools.length}
                          </span>
                        </div>
                      </td>
                      <td data-label="Guardrails">
                        <div class="cell-inline">
                          {prof.read_only ? (
                            <Badge tone="ok">
                              <LockIcon size={11} />
                              Read-Only
                            </Badge>
                          ) : (
                            <Badge tone="warn">Read / Write</Badge>
                          )}
                          <MetaText tone="muted" mono>
                            max {formatBytes(prof.max_response_bytes)}
                          </MetaText>
                        </div>
                      </td>
                      <td data-label="Headers">
                        <div class="tag-list">
                          {prof.strip_headers.map((hdr) => (
                            <MetaText
                              key={hdr}
                              tone={
                                hdr.toLowerCase() === "x-nmem-space-protocol"
                                  ? "warn"
                                  : "muted"
                              }
                              mono
                            >
                              strip:{hdr}
                            </MetaText>
                          ))}
                          {injectedKeys.map((k) => (
                            <MetaText key={`inj-${k}`} tone="accent" mono>
                              +{k}
                            </MetaText>
                          ))}
                          {prof.strip_headers.length === 0 &&
                          injectedKeys.length === 0 ? (
                            <span class="cell-sub">—</span>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section class="section-block">
        <SectionHeader
          title="Logical Model Northbound Contracts"
          count={snapshot.model_contracts.length}
        />

        {snapshot.model_contracts.length === 0 ? (
          <EmptyState text="No logical model aliases declared." />
        ) : (
          <div class="table-surface">
            <table class="data-table">
              <thead>
                <tr>
                  {MODEL_COLS.map((c) => (
                    <th key={c}>{c}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {snapshot.model_contracts.map((mc) => (
                  <tr
                    key={mc.alias}
                    data-cardo-entity="model"
                    data-cardo-id={mc.alias}
                    data-cardo-health={mc.enabled ? "healthy" : "unknown"}
                  >
                    <td data-label="Logical Alias">
                      <div class="cell-stack">
                        <span class="entity-head">
                          <StatusDot
                            tone={mc.enabled ? "ok" : "muted"}
                            label={mc.enabled ? "Contract enabled" : "Contract disabled"}
                          />
                          <span class="mono cell-primary nowrap">{mc.alias}</span>
                        </span>
                        {!mc.enabled ? (
                          <MetaText tone="muted">Disabled</MetaText>
                        ) : null}
                      </div>
                    </td>
                    <td class="mono" data-label="Upstream Target">
                      <span class="cell-inline">
                        <span>{mc.upstream_id}</span>
                        <span class="flow-arrow" aria-hidden="true">
                          →
                        </span>
                        <span class="cell-primary">{mc.upstream_model}</span>
                      </span>
                    </td>
                    <td class="mono num" data-label="Context / Max Out">
                      <span class="cell-inline">
                        <span class="cell-primary">
                          {formatContextWindow(mc.context_window)}
                        </span>
                        {mc.max_output_tokens !== null ? (
                          <span class="cell-sub">
                            / out {formatContextWindow(mc.max_output_tokens)}
                          </span>
                        ) : null}
                      </span>
                    </td>
                    <td data-label="Effort Policy">
                      <div class="effort-stack">
                        {mc.allowed_efforts.length > 0 ? (
                          <div class="tag-list">
                            {mc.allowed_efforts.map((eff) => (
                              <Badge key={`ok-${eff}`} tone="ok" mono>
                                {eff}
                              </Badge>
                            ))}
                          </div>
                        ) : null}
                        {mc.denied_efforts.length > 0 ? (
                          <div class="tag-list">
                            {mc.denied_efforts.map((eff) => (
                              <Badge
                                key={`no-${eff}`}
                                tone="crit"
                                mono
                                className="effort-denied"
                              >
                                {eff}
                              </Badge>
                            ))}
                          </div>
                        ) : null}
                      </div>
                    </td>
                    <td class="mono num" data-label="Rate & Budget">
                      <div class="cell-inline">
                        <span>
                          {mc.rpm_limit !== null ? `${mc.rpm_limit} RPM` : "—"}
                        </span>
                        <span class="cell-sub">·</span>
                        <span>
                          {mc.daily_budget_usd !== null
                            ? `$${mc.daily_budget_usd.toFixed(2)}/d`
                            : "—"}
                        </span>
                      </div>
                    </td>
                    <td class="cell-sub" data-label="Phase Note">{mc.phase_note || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section class="section-block">
        <SectionHeader title="30-Second Client Setup & Cardo MCP Control" />

        <div class="split-surface">
          <AiConnectSnippetsPane
            snippets={snapshot.client_snippets}
            activeSnippet={activeSnippet}
            copiedKey={copiedKey}
            onSelectClient={setActiveClient}
            onCopy={copy}
          />

          <div class="split-pane">
            <div class="pane-head">
              <div class="cell-inline">
                <h3 class="pane-title">Cardo MCP Control</h3>
                <span class="cell-sub" aria-hidden="true">
                  ·
                </span>
                <MetaText tone="muted" mono>
                  {snapshot.control_mcp_path}
                </MetaText>
              </div>
              <div class="section-actions">
                <button
                  type="button"
                  class="btn btn-sm btn-primary"
                  onClick={() => setPlanOpen(true)}
                >
                  <DiffIcon size={13} />
                  Plan YAML
                </button>
                <button
                  type="button"
                  class="btn btn-sm btn-danger"
                  disabled={!snapshot.can_rollback || rollingBack}
                  onClick={() => setConfirmRollback(true)}
                  title={
                    snapshot.can_rollback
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
                    onClick={() => void handleRollback()}
                  >
                    {rollingBack ? "Restoring..." : "Confirm Rollback"}
                  </button>
                  <button
                    type="button"
                    class="btn btn-sm btn-ghost"
                    disabled={rollingBack}
                    onClick={() => setConfirmRollback(false)}
                  >
                    Cancel
                  </button>
                </div>
              </InlineBanner>
            ) : null}

            {snapshot.recent_plans.length === 0 ? (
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
                    {snapshot.recent_plans.map((plan) => (
                      <tr
                        key={plan.plan_id}
                        data-cardo-entity="plan"
                        data-cardo-id={plan.plan_id}
                        data-cardo-severity={planSeverity(plan.status)}
                      >
                        <td data-label="Plan">
                          <div class="cell-stack">
                            <span class="mono num cell-primary">
                              {plan.plan_id}
                            </span>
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
        </div>
      </section>

      {planOpen ? (
        <AiConnectPlanDrawer
          onClose={() => setPlanOpen(false)}
          onApplied={(receipt) => {
            setControlNotice(
              receipt.rolled_back_on_error
                ? {
                    tone: "warn",
                    text: `Plan ${receipt.plan_id} failed self-check and rolled back automatically (${formatShortSha(receipt.old_sha256)}).`,
                  }
                : {
                    tone: "ok",
                    text: `Applied plan ${receipt.plan_id} (${formatShortSha(receipt.new_sha256)}).`,
                  },
            );
            reload();
          }}
        />
      ) : null}
    </div>
  );
}
