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
import { AiConnectControlPane } from "../components/AiConnectControlPane.tsx";
import { AiConnectMcpTable } from "../components/AiConnectMcpTable.tsx";
import { AiConnectModelsTable } from "../components/AiConnectModelsTable.tsx";
import { AiConnectPlanDrawer } from "../components/AiConnectPlanDrawer.tsx";
import { AiConnectSnippetsPane } from "../components/AiConnectSnippetsPane.tsx";
import {
  EmptyState,
  InlineBanner,
  InlineErrorBanner,
  SectionHeader,
  ViewSkeleton,
} from "../components/Primitives.tsx";
import { formatShortSha } from "../lib/format.ts";
import { useCopyFeedback } from "../lib/useCopyFeedback.ts";
import { invalidateResourceCache, useResource } from "../lib/useResource.ts";
import type {
  AiConnectSnapshot,
  RollbackReceipt,
} from "../types/cardo.ts";

export interface AiConnectViewProps {
  refreshSeq: number;
}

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

      <AiConnectMcpTable profiles={snapshot.mcp_profiles} />
      <AiConnectModelsTable contracts={snapshot.model_contracts} />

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

          <AiConnectControlPane
            controlMcpPath={snapshot.control_mcp_path}
            canRollback={snapshot.can_rollback}
            recentPlans={snapshot.recent_plans}
            confirmRollback={confirmRollback}
            rollingBack={rollingBack}
            onOpenPlan={() => setPlanOpen(true)}
            onRequestRollback={() => setConfirmRollback(true)}
            onConfirmRollback={() => void handleRollback()}
            onCancelRollback={() => setConfirmRollback(false)}
          />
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
