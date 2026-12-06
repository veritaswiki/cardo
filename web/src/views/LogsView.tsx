/**
 * 我在解决什么问题？
 * 当任意一台机器、业务服务或 AI 链路变慢或报错时，日志往往散落多处且含敏感凭据；
 * 本页提供极简三筛选统一脱敏流与网关脉冲归因标签，并支持一键导出脱敏诊断快照交给任意 Agent 排障。
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  CACHE_KEYS,
  diagnosticSnapshotFilename,
  fetchDiagnostics,
  fetchLogs,
  formatDiagnosticSnapshot,
} from "../api/client.ts";
import { Drawer } from "../components/Drawer.tsx";
import {
  CheckIcon,
  CopyIcon,
  DownloadIcon,
  PauseIcon,
  PlayIcon,
  SearchIcon,
} from "../components/Icons.tsx";
import {
  EmptyState,
  InlineBanner,
  InlineErrorBanner,
  Kbd,
  KvItem,
  SectionHeader,
  ViewSkeleton,
} from "../components/Primitives.tsx";
import {
  VirtualLogList,
  filterLogEntriesOptimistic,
} from "../components/VirtualLogList.tsx";
import {
  formatBytes,
  formatLatencyMs,
  formatShortSha,
  streamKindLabel,
} from "../lib/format.ts";
import { useCopyFeedback } from "../lib/useCopyFeedback.ts";
import { useResource } from "../lib/useResource.ts";
import type {
  DiagnosticBundle,
  LogEntry,
  LogQueryParams,
  LogsResponse,
  StreamKind,
} from "../types/cardo.ts";

export interface LogsViewProps {
  refreshSeq: number;
  autoExport?: boolean;
  onAutoExportConsumed?: () => void;
}

const STREAM_KIND_OPTIONS: Array<{ value: StreamKind; label: string }> = [
  { value: "gateway_pulse", label: "Gateway Pulse" },
  { value: "probe_log", label: "Node Probe" },
  { value: "systemd_log", label: "Systemd Service" },
  { value: "file_log", label: "File Log" },
  { value: "audit_event", label: "Audit Event" },
];

function DiagnosticDrawer({
  bundle,
  onClose,
}: {
  bundle: DiagnosticBundle;
  onClose: () => void;
}) {
  const { copiedKey, copyError, copy, clearCopyError } = useCopyFeedback();
  const formattedJson = formatDiagnosticSnapshot(bundle);
  const filename = diagnosticSnapshotFilename(bundle);
  const copied = copiedKey === "diagnostic-json";

  function handleDownload() {
    const blob = new Blob([formattedJson], {
      type: "application/json;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  return (
    <Drawer
      title="Redacted Diagnostic Pack"
      subtitle={filename}
      width="wide"
      closeLabel="Close diagnostic export"
      entity="diagnostics"
      entityId={bundle.config_sha256}
      onClose={onClose}
    >
      {copyError ? (
        <InlineBanner tone="crit" onDismiss={clearCopyError}>
          <span>{copyError}</span>
        </InlineBanner>
      ) : null}

      <dl class="kv-grid">
        <KvItem label="Cardo Version" value={`v${bundle.cardo_version}`} />
        <KvItem
          label="Overall / Config SHA"
          value={`${bundle.overall} · ${formatShortSha(bundle.config_sha256)}`}
        />
        <KvItem
          label="Active Streams / Dropped"
          value={`${bundle.active_streams} / ${bundle.dropped_events}`}
        />
        <KvItem
          label="Payload Coverage"
          value={`${bundle.nodes.length} nodes · ${bundle.recent_errors.length} errs · ${bundle.recent_pulses.length} pulses`}
        />
      </dl>

      <div class="section-actions">
        <button
          type="button"
          class="btn btn-primary"
          onClick={() => void copy(formattedJson, "diagnostic-json")}
        >
          {copied ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
          {copied ? "Copied JSON" : "Copy JSON for Agent"}
        </button>
        <button type="button" class="btn" onClick={handleDownload}>
          <DownloadIcon size={14} />
          Download .json
        </button>
      </div>

      <pre class="code-block">
        <code>{formattedJson}</code>
      </pre>
    </Drawer>
  );
}

function LogEntryDrawer({
  entry,
  onClose,
}: {
  entry: LogEntry;
  onClose: () => void;
}) {
  const { copiedKey, copyError, copy, clearCopyError } = useCopyFeedback();
  const formattedJson = `${JSON.stringify(entry, null, 2)}\n`;
  const copied = copiedKey === "log-entry-json";

  return (
    <Drawer
      title={entry.source}
      subtitle={`${entry.ts} · ${streamKindLabel(entry.kind)}`}
      closeLabel="Close log entry detail"
      entity="log-detail"
      entityId={String(entry.id ?? entry.req_id ?? entry.ts)}
      onClose={onClose}
    >
      {copyError ? (
        <InlineBanner tone="crit" onDismiss={clearCopyError}>
          <span>{copyError}</span>
        </InlineBanner>
      ) : null}

      <dl class="kv-grid">
        <KvItem
          label="Severity / Class"
          value={`${entry.severity} · ${entry.err_class}`}
        />
        <KvItem
          label="HTTP Status"
          value={entry.status !== null ? String(entry.status) : "—"}
        />
        <KvItem
          label="Node / Service"
          value={[entry.node_id, entry.service].filter(Boolean).join(" · ") || "—"}
        />
        <KvItem
          label="Timing / Bytes"
          value={
            [
              entry.ttft_ms !== null ? `ttft ${formatLatencyMs(entry.ttft_ms)}` : null,
              entry.total_ms !== null ? formatLatencyMs(entry.total_ms) : null,
              entry.bytes !== null ? formatBytes(entry.bytes) : null,
            ]
              .filter(Boolean)
              .join(" · ") || "—"
          }
        />
      </dl>

      <div class="section-actions">
        <button
          type="button"
          class="btn btn-primary"
          onClick={() => void copy(formattedJson, "log-entry-json")}
        >
          {copied ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
          {copied ? "Copied JSON" : "Copy Entry JSON"}
        </button>
      </div>

      <section class="section-block">
        <h3 class="section-eyebrow">Redacted Message</h3>
        <pre class="code-block">
          <code>
            {entry.message}
            {entry.req_id ? `\nreq_id: ${entry.req_id}` : ""}
          </code>
        </pre>
      </section>
    </Drawer>
  );
}

export function LogsView({
  refreshSeq,
  autoExport = false,
  onAutoExportConsumed,
}: LogsViewProps) {
  const [sourceFilter, setSourceFilter] = useState<string>("all");
  const [onlyErrors, setOnlyErrors] = useState<boolean>(false);
  const [keywordInput, setKeywordInput] = useState<string>("");
  const [debouncedKeyword, setDebouncedKeyword] = useState<string>("");
  const [live, setLive] = useState<boolean>(true);

  const [exporting, setExporting] = useState<boolean>(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const [diagnosticBundle, setDiagnosticBundle] =
    useState<DiagnosticBundle | null>(null);
  const [selectedEntry, setSelectedEntry] = useState<LogEntry | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedKeyword(keywordInput.trim());
    }, 180);
    return () => window.clearTimeout(timer);
  }, [keywordInput]);

  const logsCacheKey = `${CACHE_KEYS.logsPrefix}${sourceFilter}|${onlyErrors ? 1 : 0}|${debouncedKeyword}`;

  const {
    data: response,
    loading,
    refreshing,
    error,
    reload,
  } = useResource<LogsResponse>(
    (signal) => {
      const query: LogQueryParams = {
        only_errors: onlyErrors,
        keyword: debouncedKeyword || undefined,
        limit: 200,
      };
      if (sourceFilter.startsWith("kind:")) {
        query.kind = sourceFilter.slice(5) as StreamKind;
      } else if (sourceFilter.startsWith("source:")) {
        query.source = sourceFilter.slice(7);
      }
      return fetchLogs(query, signal).then((res) => res.data);
    },
    {
      cacheKey: logsCacheKey,
      refreshSeq,
      deps: [sourceFilter, onlyErrors, debouncedKeyword],
      pollIntervalMs: 5000,
      pollEnabled: live,
      errorFallback: "Failed to load logs",
    },
  );

  const mountedRef = useRef<boolean>(false);
  const exportCtrlRef = useRef<AbortController | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      exportCtrlRef.current?.abort();
      exportCtrlRef.current = null;
    };
  }, []);

  const handleExportDiagnostics = useCallback(async () => {
    exportCtrlRef.current?.abort();
    const ctrl = new AbortController();
    exportCtrlRef.current = ctrl;

    setExporting(true);
    setExportError(null);
    try {
      const res = await fetchDiagnostics(ctrl.signal);
      if (
        !mountedRef.current ||
        ctrl.signal.aborted ||
        exportCtrlRef.current !== ctrl
      ) {
        return;
      }
      setDiagnosticBundle(res.data);
    } catch (err) {
      if (
        !mountedRef.current ||
        ctrl.signal.aborted ||
        exportCtrlRef.current !== ctrl
      ) {
        return;
      }
      setExportError(
        err instanceof Error
          ? err.message
          : "Failed to fetch diagnostic snapshot",
      );
    } finally {
      if (exportCtrlRef.current === ctrl) {
        exportCtrlRef.current = null;
        if (mountedRef.current) {
          setExporting(false);
        }
      }
    }
  }, []);

  useEffect(() => {
    if (autoExport) {
      onAutoExportConsumed?.();
      void handleExportDiagnostics();
    }
  }, [autoExport, onAutoExportConsumed, handleExportDiagnostics]);

  const isOptimisticPending =
    keywordInput.trim() !== debouncedKeyword || refreshing;

  const displayedEntries = useMemo(() => {
    if (!response) return [];
    if (!isOptimisticPending) return response.entries;
    return filterLogEntriesOptimistic(response.entries, {
      sourceFilter,
      onlyErrors,
      keyword: keywordInput,
    });
  }, [response, isOptimisticPending, sourceFilter, onlyErrors, keywordInput]);

  return (
    <div class="view-stack" data-cardo-view="logs">
      <SectionHeader
        title="Unified Redacted Log Stream"
        count={
          response
            ? `${displayedEntries.length} / ${response.total_matched} matched${response.truncated ? " (truncated)" : ""}`
            : undefined
        }
        actions={
          <button
            type="button"
            class="btn btn-primary"
            disabled={exporting}
            onClick={() => void handleExportDiagnostics()}
          >
            <DownloadIcon size={14} />
            {exporting ? "Exporting..." : "Export Diagnostic Pack"}
          </button>
        }
      />

      {error ? <InlineErrorBanner message={error} onRetry={reload} /> : null}

      {exportError ? (
        <InlineBanner tone="crit" onDismiss={() => setExportError(null)}>
          <span>{exportError}</span>
        </InlineBanner>
      ) : null}

      <section class="logs-toolbar" aria-label="Log stream filters">
        <div class="logs-controls">
          <select
            class="control-select"
            aria-label="Filter by source or stream kind"
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.currentTarget.value)}
          >
            <option value="all">All sources</option>
            <optgroup label="Stream Kind">
              {STREAM_KIND_OPTIONS.map((opt) => (
                <option key={opt.value} value={`kind:${opt.value}`}>
                  {opt.label}
                </option>
              ))}
            </optgroup>
            {response && response.available_sources.length > 0 ? (
              <optgroup label="Active Sources">
                {response.available_sources.map((src) => (
                  <option key={src} value={`source:${src}`}>
                    {src}
                  </option>
                ))}
              </optgroup>
            ) : null}
          </select>

          <div class="segment-group" role="group" aria-label="Severity filter">
            <button
              type="button"
              class={`segment-btn${!onlyErrors ? " segment-btn-active" : ""}`}
              aria-pressed={!onlyErrors}
              onClick={() => setOnlyErrors(false)}
            >
              All
            </button>
            <button
              type="button"
              class={`segment-btn${onlyErrors ? " segment-btn-active" : ""}`}
              aria-pressed={onlyErrors}
              onClick={() => setOnlyErrors(true)}
            >
              Errors only
            </button>
          </div>

          <div class="search-wrap">
            <SearchIcon class="search-wrap-icon" size={14} />
            <input
              type="text"
              class="control-input"
              data-cardo-search=""
              aria-label="Search logs by keyword"
              placeholder="Filter redacted message, req_id, service..."
              value={keywordInput}
              onInput={(e) => setKeywordInput(e.currentTarget.value)}
            />
            {!keywordInput ? (
              <span class="search-kbd-hint" aria-hidden="true">
                <Kbd>/</Kbd>
              </span>
            ) : null}
          </div>
        </div>

        <button
          type="button"
          class="btn btn-sm"
          onClick={() => setLive((prev) => !prev)}
          aria-pressed={live}
          title={live ? "Pause live 5s polling" : "Resume live 5s polling"}
        >
          {live ? <PauseIcon size={12} /> : <PlayIcon size={12} />}
          {live ? "Live" : "Paused"}
        </button>
      </section>

      {!response && loading ? (
        <ViewSkeleton variant="logs" />
      ) : displayedEntries.length === 0 ? (
        <EmptyState
          text="No redacted log entries match the active filters."
          actionLabel={
            sourceFilter !== "all" || onlyErrors || keywordInput
              ? "Reset filters"
              : undefined
          }
          onAction={
            sourceFilter !== "all" || onlyErrors || keywordInput
              ? () => {
                  setSourceFilter("all");
                  setOnlyErrors(false);
                  setKeywordInput("");
                  setDebouncedKeyword("");
                }
              : undefined
          }
        />
      ) : (
        <VirtualLogList
          entries={displayedEntries}
          onSelectEntry={setSelectedEntry}
        />
      )}

      {selectedEntry ? (
        <LogEntryDrawer
          entry={selectedEntry}
          onClose={() => setSelectedEntry(null)}
        />
      ) : null}

      {diagnosticBundle ? (
        <DiagnosticDrawer
          bundle={diagnosticBundle}
          onClose={() => setDiagnosticBundle(null)}
        />
      ) : null}
    </div>
  );
}
