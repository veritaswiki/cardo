/**
 * 我在解决什么问题？
 * 防止任意 Agent 接入时发生 100+ MCP 工具面爆炸、坏请求头（如 x-nmem-space-protocol）打挂链路，
 * 或上游模型变更触发 404 雪崩；同时提供 30 秒脱敏接入片段与可 Dry-Run / 回滚的 Cardo MCP 控制面。
 */

import { useCallback, useEffect, useState } from "react";
import {
  fetchAiConnect,
  postControlApply,
  postControlPlan,
  postControlRollback,
} from "../api/client.ts";
import {
  CheckIcon,
  CloseIcon,
  CopyIcon,
  DiffIcon,
  LockIcon,
  UndoIcon,
} from "../components/Icons.tsx";
import {
  Badge,
  EmptyState,
  InlineErrorBanner,
  StatusDot,
} from "../components/Primitives.tsx";
import {
  formatBytes,
  formatContextWindow,
  formatDiffValue,
  formatRelativeTime,
  formatShortSha,
  healthTone,
} from "../lib/format.ts";
import type {
  AiConnectSnapshot,
  ApplyReceipt,
  PlanReceipt,
  RollbackReceipt,
} from "../types/cardo.ts";

export interface AiConnectViewProps {
  refreshSeq: number;
}

const SAMPLE_PLAN_PLACEHOLDER = `# Paste proposed cardo.yaml to run schema, conflict, and diff dry-run
version: 1
server:
  bind_host: "127.0.0.1"
  port: 18080
`;

function PlanDiffDrawer({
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

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  async function handlePlan() {
    if (!yamlText.trim()) {
      setDrawerError("Provide YAML configuration content before running a dry-run plan.");
      return;
    }
    setPlanning(true);
    setDrawerError(null);
    setApplyReceipt(null);
    try {
      const res = await postControlPlan(yamlText);
      setPlanReceipt(res.data);
    } catch (err) {
      setPlanReceipt(null);
      setDrawerError(err instanceof Error ? err.message : "Plan dry-run failed");
    } finally {
      setPlanning(false);
    }
  }

  async function handleApply() {
    if (!planReceipt || !planReceipt.diff.valid) return;
    setApplying(true);
    setDrawerError(null);
    try {
      const res = await postControlApply(planReceipt.plan_id);
      setApplyReceipt(res.data);
      onApplied(res.data);
    } catch (err) {
      setDrawerError(err instanceof Error ? err.message : "Apply plan failed");
    } finally {
      setApplying(false);
    }
  }

  const totalDiffItems = planReceipt
    ? planReceipt.diff.added.length +
      planReceipt.diff.removed.length +
      planReceipt.diff.changed.length
    : 0;

  return (
    <div
      className="drawer-scrim"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside
        className="drawer-panel drawer-panel-wide"
        role="dialog"
        aria-modal="true"
        aria-label="Cardo YAML Plan and Apply"
      >
        <div className="drawer-head">
          <div className="cell-stack">
            <h3 className="drawer-title">Declarative Config Plan / Dry-Run</h3>
            <span className="drawer-subtitle">
              POST /api/control/plan → review diff → POST /api/control/apply
            </span>
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={onClose}
            aria-label="Close plan drawer"
          >
            <CloseIcon size={14} />
          </button>
        </div>

        <div className="drawer-body">
          {drawerError ? <InlineErrorBanner message={drawerError} /> : null}

          {applyReceipt ? (
            <div className="inline-notice" role="status">
              <span className="mono">
                {applyReceipt.rolled_back_on_error
                  ? `Self-check failed; auto-rolled back (${formatShortSha(applyReceipt.old_sha256)})`
                  : `Applied ${applyReceipt.plan_id} (${formatShortSha(applyReceipt.old_sha256)} → ${formatShortSha(applyReceipt.new_sha256)})`}
              </span>
            </div>
          ) : null}

          <section className="section-block">
            <label htmlFor="cardo-plan-yaml" className="section-eyebrow">
              Proposed YAML (zero plaintext secrets; use env: / file: references)
            </label>
            <textarea
              id="cardo-plan-yaml"
              className="yaml-textarea"
              value={yamlText}
              onChange={(e) => setYamlText(e.target.value)}
              placeholder={SAMPLE_PLAN_PLACEHOLDER}
              spellCheck={false}
            />
            <div className="section-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void handlePlan()}
                disabled={planning || applying}
              >
                <DiffIcon size={14} />
                {planning ? "Validating..." : "Run Dry-Run Plan"}
              </button>
              {planReceipt ? (
                <button
                  type="button"
                  className="btn"
                  onClick={() => void handleApply()}
                  disabled={!planReceipt.diff.valid || applying || Boolean(applyReceipt)}
                >
                  {applying ? "Applying..." : `Apply Plan (${planReceipt.plan_id.slice(0, 12)})`}
                </button>
              ) : null}
            </div>
          </section>

          {planReceipt ? (
            <section className="section-block">
              <header className="section-header">
                <div className="section-title-group">
                  <h4 className="section-eyebrow">Dry-Run Diff</h4>
                  <Badge tone={planReceipt.diff.valid ? "ok" : "crit"}>
                    {planReceipt.diff.valid ? "Valid" : "Blocked"}
                  </Badge>
                </div>
                <span className="cell-sub mono num">
                  {formatShortSha(planReceipt.diff.old_sha256)} →{" "}
                  {formatShortSha(planReceipt.proposed_sha256)}
                </span>
              </header>

              {planReceipt.diff.errors.length > 0 ? (
                <div className="inline-error" role="alert">
                  <div className="cell-stack">
                    {planReceipt.diff.errors.map((e, idx) => (
                      <span key={idx} className="mono">
                        {e}
                      </span>
                    ))}
                  </div>
                </div>
              ) : null}

              {planReceipt.diff.warnings.length > 0 ? (
                <div className="confirm-bar">
                  <div className="cell-stack">
                    {planReceipt.diff.warnings.map((w, idx) => (
                      <span key={idx} className="mono">
                        Warning: {w}
                      </span>
                    ))}
                  </div>
                </div>
              ) : null}

              {totalDiffItems === 0 ? (
                <EmptyState text="No structural diff between active configuration and proposed YAML." />
              ) : (
                <div className="diff-list">
                  {planReceipt.diff.added.map((entry, idx) => (
                    <div key={`add-${idx}`} className="diff-row diff-add">
                      <span>+</span>
                      <span>
                        {entry.path} = {formatDiffValue(entry.value)}
                      </span>
                    </div>
                  ))}
                  {planReceipt.diff.changed.map((chg, idx) => (
                    <div key={`chg-${idx}`} className="diff-row diff-chg">
                      <span>~</span>
                      <span>
                        {chg.path}: {formatDiffValue(chg.before)} →{" "}
                        {formatDiffValue(chg.after)}
                      </span>
                    </div>
                  ))}
                  {planReceipt.diff.removed.map((entry, idx) => (
                    <div key={`rem-${idx}`} className="diff-row diff-rem">
                      <span>-</span>
                      <span>
                        {entry.path} = {formatDiffValue(entry.value)}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </section>
          ) : null}
        </div>
      </aside>
    </div>
  );
}

export function AiConnectView({ refreshSeq }: AiConnectViewProps) {
  const [snapshot, setSnapshot] = useState<AiConnectSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeClient, setActiveClient] = useState<string>("");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [planOpen, setPlanOpen] = useState(false);
  const [confirmRollback, setConfirmRollback] = useState(false);
  const [rollingBack, setRollingBack] = useState(false);
  const [controlNotice, setControlNotice] = useState<string | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    try {
      const res = await fetchAiConnect(signal);
      setSnapshot(res.data);
      setActiveClient((prev) => {
        if (prev && res.data.client_snippets.some((s) => s.client === prev)) {
          return prev;
        }
        return res.data.client_snippets[0]?.client ?? "";
      });
      setError(null);
    } catch (err) {
      if (signal?.aborted) return;
      setError(
        err instanceof Error ? err.message : "Failed to load AI Connect snapshot",
      );
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const ctrl = new AbortController();
    void load(ctrl.signal);
    return () => ctrl.abort();
  }, [load, refreshSeq]);

  async function handleCopy(key: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((current) => (current === key ? null : current));
      }, 1800);
    } catch {
      setError("Clipboard write unavailable in this browser context.");
    }
  }

  async function handleRollback() {
    setRollingBack(true);
    setError(null);
    try {
      const res = await postControlRollback();
      const receipt: RollbackReceipt = res.data;
      setConfirmRollback(false);
      setControlNotice(
        `Rolled back to ${formatShortSha(receipt.restored_sha256)} (${receipt.restored_from})`,
      );
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Rollback failed");
    } finally {
      setRollingBack(false);
    }
  }

  if (error && !snapshot) {
    return <InlineErrorBanner message={error} onRetry={() => void load()} />;
  }

  if (!snapshot) {
    return (
      <EmptyState
        text={loading ? "Loading AI Connect policies..." : "No AI Connect snapshot available."}
      />
    );
  }

  const activeSnippet =
    snapshot.client_snippets.find((s) => s.client === activeClient) ??
    snapshot.client_snippets[0] ??
    null;

  return (
    <div className="view-stack">
      {error ? (
        <InlineErrorBanner message={error} onRetry={() => void load()} />
      ) : null}

      {controlNotice ? (
        <div className="inline-notice" role="status">
          <span className="mono">{controlNotice}</span>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setControlNotice(null)}
          >
            Dismiss
          </button>
        </div>
      ) : null}

      {/* 1. Virtual MCP Policy Table */}
      <section className="section-block">
        <header className="section-header">
          <div className="section-title-group">
            <h2 className="section-eyebrow">Virtual MCP Policy Gate</h2>
            <span className="section-count">{snapshot.mcp_profiles.length}</span>
          </div>
        </header>

        {snapshot.mcp_profiles.length === 0 ? (
          <EmptyState text="No virtual MCP profiles configured." />
        ) : (
          <div className="table-surface">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Profile &amp; Path</th>
                  <th>Upstream / Auth</th>
                  <th>Tool Pruning</th>
                  <th>Guardrails</th>
                  <th>Stripped &amp; Injected Headers</th>
                </tr>
              </thead>
              <tbody>
                {snapshot.mcp_profiles.map((prof) => {
                  const upstreamCount = prof.upstream_tool_count;
                  const reductionPct =
                    upstreamCount !== null && upstreamCount > prof.exposed_tool_count
                      ? Math.round(
                          ((upstreamCount - prof.exposed_tool_count) /
                            upstreamCount) *
                            100,
                        )
                      : null;
                  const injectedKeys = Object.keys(prof.inject_headers);

                  return (
                    <tr key={prof.id}>
                      <td>
                        <div className="cell-stack">
                          <div className="cell-inline">
                            <StatusDot tone={healthTone(prof.health)} />
                            <span className="cell-primary">{prof.id}</span>
                          </div>
                          <span className="cell-sub mono">{prof.path}</span>
                        </div>
                      </td>
                      <td>
                        <div className="cell-stack">
                          <span className="mono">{prof.upstream_id}</span>
                          <div>
                            <Badge tone="muted" mono>
                              {prof.auth_scheme}
                            </Badge>
                          </div>
                        </div>
                      </td>
                      <td>
                        <div className="cell-stack">
                          <div className="cell-inline mono num">
                            <span className="cell-primary">
                              {upstreamCount !== null ? upstreamCount : "—"} →{" "}
                              {prof.exposed_tool_count}
                            </span>
                            {reductionPct !== null ? (
                              <Badge tone="ok" mono>
                                -{reductionPct}%
                              </Badge>
                            ) : null}
                          </div>
                          <span className="cell-sub mono num">
                            allow {prof.allow_tools.length} · deny {prof.deny_tools.length}
                          </span>
                        </div>
                      </td>
                      <td>
                        <div className="cell-inline">
                          {prof.read_only ? (
                            <Badge tone="ok">
                              <LockIcon size={11} />
                              Read-Only
                            </Badge>
                          ) : (
                            <Badge tone="warn">Read / Write</Badge>
                          )}
                          <Badge tone="muted" mono>
                            max {formatBytes(prof.max_response_bytes)}
                          </Badge>
                        </div>
                      </td>
                      <td>
                        <div className="tag-list">
                          {prof.strip_headers.map((hdr) => {
                            const isKnownBadHeader =
                              hdr.toLowerCase() === "x-nmem-space-protocol";
                            return (
                              <Badge
                                key={hdr}
                                tone={isKnownBadHeader ? "warn" : "muted"}
                                mono
                              >
                                strip:{hdr}
                              </Badge>
                            );
                          })}
                          {injectedKeys.map((k) => (
                            <Badge key={`inj-${k}`} tone="accent" mono>
                              +{k}
                            </Badge>
                          ))}
                          {prof.strip_headers.length === 0 &&
                          injectedKeys.length === 0 ? (
                            <span className="cell-sub">—</span>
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

      {/* 2. Logical Model Contract Table */}
      <section className="section-block">
        <header className="section-header">
          <div className="section-title-group">
            <h2 className="section-eyebrow">Logical Model Northbound Contracts</h2>
            <span className="section-count">{snapshot.model_contracts.length}</span>
          </div>
        </header>

        {snapshot.model_contracts.length === 0 ? (
          <EmptyState text="No logical model aliases declared." />
        ) : (
          <div className="table-surface">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Logical Alias</th>
                  <th>Upstream Target</th>
                  <th>Context / Max Out</th>
                  <th>Effort Policy</th>
                  <th>Rate &amp; Budget</th>
                  <th>Phase Note</th>
                </tr>
              </thead>
              <tbody>
                {snapshot.model_contracts.map((mc) => (
                  <tr key={mc.alias}>
                    <td>
                      <div className="cell-inline">
                        <StatusDot tone={mc.enabled ? "ok" : "muted"} />
                        <span className="mono cell-primary">{mc.alias}</span>
                        {!mc.enabled ? <Badge tone="muted">Disabled</Badge> : null}
                      </div>
                    </td>
                    <td className="mono">
                      <span>{mc.upstream_id}</span>
                      <span className="flow-arrow" aria-hidden="true">
                        →
                      </span>
                      <span className="cell-primary">{mc.upstream_model}</span>
                    </td>
                    <td className="mono num">
                      <span className="cell-primary">
                        {formatContextWindow(mc.context_window)}
                      </span>
                      {mc.max_output_tokens !== null ? (
                        <span className="cell-sub">
                          {" "}
                          / out {formatContextWindow(mc.max_output_tokens)}
                        </span>
                      ) : null}
                    </td>
                    <td>
                      <div className="tag-list">
                        {mc.allowed_efforts.map((eff) => (
                          <Badge key={`ok-${eff}`} tone="ok" mono>
                            {eff}
                          </Badge>
                        ))}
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
                    </td>
                    <td className="mono num">
                      <div className="cell-inline">
                        <span>
                          {mc.rpm_limit !== null ? `${mc.rpm_limit} RPM` : "—"}
                        </span>
                        <span className="cell-sub">·</span>
                        <span>
                          {mc.daily_budget_usd !== null
                            ? `$${mc.daily_budget_usd.toFixed(2)}/d`
                            : "—"}
                        </span>
                      </div>
                    </td>
                    <td className="cell-sub">{mc.phase_note || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 3. 30-Second One-Click Setup & Cardo MCP Control Split Surface */}
      <section className="section-block">
        <header className="section-header">
          <div className="section-title-group">
            <h2 className="section-eyebrow">
              30-Second Client Setup &amp; Cardo MCP Control
            </h2>
          </div>
        </header>

        <div className="split-surface">
          {/* Left: Client snippets */}
          <div className="split-pane">
            <div className="pane-head">
              <h3 className="pane-title">Sanitized Client Snippets</h3>
              {activeSnippet ? (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    void handleCopy(activeSnippet.client, activeSnippet.snippet)
                  }
                >
                  {copiedKey === activeSnippet.client ? (
                    <>
                      <CheckIcon size={13} />
                      Copied
                    </>
                  ) : (
                    <>
                      <CopyIcon size={13} />
                      Copy Snippet
                    </>
                  )}
                </button>
              ) : null}
            </div>

            {snapshot.client_snippets.length === 0 ? (
              <EmptyState text="No client snippets returned by Cardo." />
            ) : (
              <>
                <div className="client-tab-strip" role="tablist">
                  {snapshot.client_snippets.map((bundle) => {
                    const isActive = bundle.client === activeSnippet?.client;
                    return (
                      <button
                        key={bundle.client}
                        type="button"
                        role="tab"
                        aria-selected={isActive}
                        className={`client-tab${isActive ? " client-tab-active" : ""}`}
                        onClick={() => setActiveClient(bundle.client)}
                      >
                        {bundle.label}
                      </button>
                    );
                  })}
                </div>

                {activeSnippet ? (
                  <>
                    <div className="cell-inline">
                      <Badge tone="accent" mono>
                        {activeSnippet.transport}
                      </Badge>
                      <span className="cell-sub mono">
                        {activeSnippet.endpoint_url}
                      </span>
                    </div>
                    <pre className="code-block">
                      <code>{activeSnippet.snippet}</code>
                    </pre>
                    {activeSnippet.notes.length > 0 ? (
                      <ul className="notes-list">
                        {activeSnippet.notes.map((note, idx) => (
                          <li key={idx}>{note}</li>
                        ))}
                      </ul>
                    ) : null}
                  </>
                ) : null}
              </>
            )}
          </div>

          {/* Right: Cardo MCP Control Plane */}
          <div className="split-pane">
            <div className="pane-head">
              <div className="cell-inline">
                <h3 className="pane-title">Cardo MCP Control</h3>
                <Badge tone="muted" mono>
                  {snapshot.control_mcp_path}
                </Badge>
              </div>
              <div className="section-actions">
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => setPlanOpen(true)}
                >
                  <DiffIcon size={13} />
                  Plan YAML
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-danger"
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
              <div className="confirm-bar" role="alert">
                <span>Restore the previous 0600 config snapshot and hot-swap?</span>
                <div className="section-actions">
                  <button
                    type="button"
                    className="btn btn-sm btn-danger"
                    disabled={rollingBack}
                    onClick={() => void handleRollback()}
                  >
                    {rollingBack ? "Restoring..." : "Confirm Rollback"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    disabled={rollingBack}
                    onClick={() => setConfirmRollback(false)}
                  >
                    Cancel
                  </button>
                </div>
              </div>
            ) : null}

            {snapshot.recent_plans.length === 0 ? (
              <EmptyState text="No recent plan/apply transactions recorded." />
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Plan</th>
                    <th>Status</th>
                    <th>Diff</th>
                    <th>SHA / Time</th>
                  </tr>
                </thead>
                <tbody>
                  {snapshot.recent_plans.map((plan) => (
                    <tr key={plan.plan_id}>
                      <td>
                        <div className="cell-stack">
                          <span className="mono cell-primary">
                            {plan.plan_id.slice(0, 12)}
                          </span>
                          <span className="cell-sub">{plan.summary}</span>
                        </div>
                      </td>
                      <td>
                        <Badge
                          tone={
                            plan.status === "applied"
                              ? "ok"
                              : plan.status === "rolled_back"
                                ? "warn"
                                : "muted"
                          }
                          mono
                        >
                          {plan.status}
                        </Badge>
                      </td>
                      <td className="mono num">
                        +{plan.added_count} ~{plan.changed_count} -
                        {plan.removed_count}
                      </td>
                      <td>
                        <div className="cell-stack mono">
                          <span>{formatShortSha(plan.config_sha256)}</span>
                          <span className="cell-sub">
                            {formatRelativeTime(plan.created_at)}
                          </span>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </section>

      {planOpen ? (
        <PlanDiffDrawer
          onClose={() => setPlanOpen(false)}
          onApplied={(receipt) => {
            setControlNotice(
              receipt.rolled_back_on_error
                ? `Plan ${receipt.plan_id} failed self-check and rolled back automatically.`
                : `Applied plan ${receipt.plan_id} (${formatShortSha(receipt.new_sha256)}).`,
            );
            void load();
          }}
        />
      ) : null}
    </div>
  );
}
