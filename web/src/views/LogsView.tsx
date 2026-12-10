/**
 * 我在解决什么问题？
 * 当任意一台机器、业务服务或 AI 链路变慢或报错时，日志往往散落多处且含敏感凭据；
 * 本页提供极简三筛选统一脱敏流与网关脉冲归因标签，并支持一键导出脱敏诊断快照交给任意 Agent 排障。
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { fetchDiagnostics, fetchLogs } from "../api/client.ts";
import {
  DownloadIcon,
  PauseIcon,
  PlayIcon,
  SearchIcon,
} from "../components/Icons.tsx";
import { DiagnosticDrawer, LogEntryDrawer } from "../components/LogsDrawers.tsx";
import {
  EmptyState,
  InlineBanner,
  InlineErrorBanner,
  Kbd,
  SectionHeader,
  ViewSkeleton,
} from "../components/Primitives.tsx";
import {
  VirtualLogList,
  filterLogEntriesOptimistic,
} from "../components/VirtualLogList.tsx";
import {
  STREAM_KIND_OPTIONS,
  buildLogQueryParams,
  buildLogsCacheKey,
  formatMatchedCount,
  hasActiveLogFilters,
} from "../lib/logsQuery.ts";
import { useResource } from "../lib/useResource.ts";
import type {
  DiagnosticBundle,
  LogEntry,
  LogsResponse,
} from "../types/cardo.ts";

export interface LogsViewProps {
  refreshSeq: number;
  autoExport?: boolean;
  onAutoExportConsumed?: () => void;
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

  const logsCacheKey = buildLogsCacheKey(
    sourceFilter,
    onlyErrors,
    debouncedKeyword,
  );

  const {
    data: response,
    loading,
    refreshing,
    error,
    reload,
  } = useResource<LogsResponse>(
    (signal) => {
      const query = buildLogQueryParams(
        sourceFilter,
        onlyErrors,
        debouncedKeyword,
      );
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

  const filtersActive = hasActiveLogFilters(
    sourceFilter,
    onlyErrors,
    keywordInput,
  );

  return (
    <div class="view-stack" data-cardo-view="logs">
      <SectionHeader
        title="Unified Redacted Log Stream"
        count={formatMatchedCount(displayedEntries.length, response)}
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
          actionLabel={filtersActive ? "Reset filters" : undefined}
          onAction={
            filtersActive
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
