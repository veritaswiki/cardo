/**
 * 我在解决什么问题？
 * 当任意一台机器、业务服务或 AI 链路变慢或报错时，日志往往散落多处且含敏感凭据；
 * 本页提供极简三筛选统一脱敏流与网关脉冲归因标签，并支持一键导出脱敏诊断快照交给任意 Agent 排障。
 */

import { useCallback, useEffect, useState } from "react";
import {
  diagnosticSnapshotFilename,
  fetchDiagnostics,
  fetchLogs,
  formatDiagnosticSnapshot,
} from "../api/client.ts";
import {
  CheckIcon,
  CloseIcon,
  CopyIcon,
  DownloadIcon,
  PauseIcon,
  PlayIcon,
  SearchIcon,
} from "../components/Icons.tsx";
import {
  Badge,
  EmptyState,
  InlineErrorBanner,
  StatusDot,
} from "../components/Primitives.tsx";
import {
  errorClassTone,
  formatBytes,
  formatLatencyMs,
  formatShortSha,
  formatTimestampShort,
  severityTone,
  streamKindLabel,
} from "../lib/format.ts";
import type {
  DiagnosticBundle,
  LogQueryParams,
  LogsResponse,
  StreamKind,
} from "../types/cardo.ts";

export interface LogsViewProps {
  refreshSeq: number;
}

const STREAM_KIND_OPTIONS: Array<{ value: StreamKind; label: string }> = [
  { value: "gateway_pulse", label: "Gateway Pulse" },
  { value: "probe_log", label: "Node Probe" },
  { value: "systemd_log", label: "Systemd Service" },
  { value: "file_log", label: "File Log" },
  { value: "audit_event", label: "Audit Event" },
];

function statusTone(status: number): "ok" | "warn" | "crit" | "muted" {
  if (status >= 500) return "crit";
  if (status >= 400) return "warn";
  if (status >= 200 && status < 300) return "ok";
  return "muted";
}

function DiagnosticDrawer({
  bundle,
  onClose,
}: {
  bundle: DiagnosticBundle;
  onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);
  const formattedJson = formatDiagnosticSnapshot(bundle);
  const filename = diagnosticSnapshotFilename(bundle);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  async function handleCopy() {
    await navigator.clipboard.writeText(formattedJson);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  }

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
        aria-label="Redacted Diagnostic Snapshot"
      >
        <div className="drawer-head">
          <div className="cell-stack">
            <h3 className="drawer-title">脱敏诊断快照（Redacted Diagnostic Pack）</h3>
            <span className="drawer-subtitle">{filename}</span>
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={onClose}
            aria-label="Close diagnostic export"
          >
            <CloseIcon size={14} />
          </button>
        </div>

        <div className="drawer-body">
          <div className="kv-grid">
            <div className="kv-cell">
              <span className="kv-label">Cardo Version</span>
              <span className="kv-value">v{bundle.cardo_version}</span>
            </div>
            <div className="kv-cell">
              <span className="kv-label">Overall / Config SHA</span>
              <span className="kv-value">
                {bundle.overall} · {formatShortSha(bundle.config_sha256)}
              </span>
            </div>
            <div className="kv-cell">
              <span className="kv-label">Active Streams / Dropped</span>
              <span className="kv-value">
                {bundle.active_streams} / {bundle.dropped_events}
              </span>
            </div>
            <div className="kv-cell">
              <span className="kv-label">Payload Coverage</span>
              <span className="kv-value">
                {bundle.nodes.length} nodes · {bundle.recent_errors.length} errs ·{" "}
                {bundle.recent_pulses.length} pulses
              </span>
            </div>
          </div>

          <div className="section-actions">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void handleCopy()}
            >
              {copied ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
              {copied ? "Copied JSON" : "Copy JSON for Agent"}
            </button>
            <button type="button" className="btn" onClick={handleDownload}>
              <DownloadIcon size={14} />
              Download .json
            </button>
          </div>

          <pre className="code-block" style={{ maxHeight: "480px" }}>
            <code>{formattedJson}</code>
          </pre>
        </div>
      </aside>
    </div>
  );
}

export function LogsView({ refreshSeq }: LogsViewProps) {
  const [sourceFilter, setSourceFilter] = useState<string>("all");
  const [onlyErrors, setOnlyErrors] = useState<boolean>(false);
  const [keywordInput, setKeywordInput] = useState<string>("");
  const [debouncedKeyword, setDebouncedKeyword] = useState<string>("");
  const [live, setLive] = useState<boolean>(true);

  const [response, setResponse] = useState<LogsResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const [exporting, setExporting] = useState<boolean>(false);
  const [diagnosticBundle, setDiagnosticBundle] =
    useState<DiagnosticBundle | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedKeyword(keywordInput.trim());
    }, 220);
    return () => window.clearTimeout(timer);
  }, [keywordInput]);

  const buildQuery = useCallback((): LogQueryParams => {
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
    return query;
  }, [sourceFilter, onlyErrors, debouncedKeyword]);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      try {
        const res = await fetchLogs(buildQuery(), signal);
        setResponse(res.data);
        setError(null);
      } catch (err) {
        if (signal?.aborted) return;
        setError(err instanceof Error ? err.message : "Failed to load logs");
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [buildQuery],
  );

  useEffect(() => {
    const ctrl = new AbortController();
    void load(ctrl.signal);
    return () => ctrl.abort();
  }, [load, refreshSeq]);

  useEffect(() => {
    if (!live) return undefined;
    const interval = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void load();
      }
    }, 5000);
    return () => window.clearInterval(interval);
  }, [live, load]);

  async function handleExportDiagnostics() {
    setExporting(true);
    setError(null);
    try {
      const res = await fetchDiagnostics();
      setDiagnosticBundle(res.data);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Failed to fetch diagnostic snapshot",
      );
    } finally {
      setExporting(false);
    }
  }

  return (
    <div className="view-stack">
      {/* Top Section Header + Single Primary Action */}
      <header className="section-header">
        <div className="section-title-group">
          <h2 className="section-eyebrow">Unified Redacted Log Stream</h2>
          {response ? (
            <span className="section-count">
              {response.entries.length} / {response.total_matched} matched
              {response.truncated ? " (truncated)" : ""}
            </span>
          ) : null}
        </div>
        <div className="section-actions">
          <button
            type="button"
            className="btn btn-primary"
            disabled={exporting}
            onClick={() => void handleExportDiagnostics()}
          >
            <DownloadIcon size={14} />
            {exporting ? "导出中..." : "导出脱敏诊断快照"}
          </button>
        </div>
      </header>

      {error ? (
        <InlineErrorBanner message={error} onRetry={() => void load()} />
      ) : null}

      {/* Minimal 3-Control Filter Bar */}
      <section className="logs-toolbar" aria-label="Log stream filters">
        <div className="logs-controls">
          {/* Control 1: Source / Stream Kind */}
          <select
            className="control-select"
            aria-label="Filter by source or stream kind"
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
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

          {/* Control 2: Severity Toggle */}
          <div className="segment-group" role="group" aria-label="Severity filter">
            <button
              type="button"
              className={`segment-btn${!onlyErrors ? " segment-btn-active" : ""}`}
              aria-pressed={!onlyErrors}
              onClick={() => setOnlyErrors(false)}
            >
              All
            </button>
            <button
              type="button"
              className={`segment-btn${onlyErrors ? " segment-btn-active" : ""}`}
              aria-pressed={onlyErrors}
              onClick={() => setOnlyErrors(true)}
            >
              Errors only
            </button>
          </div>

          {/* Control 3: Keyword Search */}
          <div className="search-wrap">
            <SearchIcon className="search-wrap-icon" size={14} />
            <input
              type="search"
              className="control-input"
              aria-label="Search logs by keyword"
              placeholder="Filter redacted message, req_id, service..."
              value={keywordInput}
              onChange={(e) => setKeywordInput(e.target.value)}
            />
          </div>
        </div>

        <button
          type="button"
          className="btn btn-sm"
          onClick={() => setLive((prev) => !prev)}
          aria-pressed={live}
          title={live ? "Pause live 5s polling" : "Resume live 5s polling"}
        >
          {live ? <PauseIcon size={12} /> : <PlayIcon size={12} />}
          {live ? "Live" : "Paused"}
        </button>
      </section>

      {/* High-Density Monospace Unified Stream */}
      {!response && loading ? (
        <EmptyState text="Loading redacted log stream..." />
      ) : !response || response.entries.length === 0 ? (
        <EmptyState text="No redacted log entries match the active filters." />
      ) : (
        <div className="table-surface">
          <table className="data-table log-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Source / Node</th>
                <th>Kind</th>
                <th>Status / Class</th>
                <th>Timing / Bytes</th>
                <th>Redacted Message</th>
              </tr>
            </thead>
            <tbody>
              {response.entries.map((entry, idx) => {
                const rowTone = severityTone(entry.severity);
                const rowClass =
                  rowTone === "crit"
                    ? "log-row-crit"
                    : rowTone === "warn"
                      ? "log-row-warn"
                      : "";
                const sourceMeta = [entry.node_id, entry.service]
                  .filter(Boolean)
                  .join(" · ");

                return (
                  <tr
                    key={entry.id ?? `${entry.ts}-${entry.req_id ?? idx}`}
                    className={rowClass}
                  >
                    <td className="num" title={entry.ts}>
                      {formatTimestampShort(entry.ts)}
                    </td>
                    <td>
                      <div className="cell-stack">
                        <div className="cell-inline">
                          <StatusDot tone={rowTone} />
                          <span className="cell-primary">{entry.source}</span>
                        </div>
                        {sourceMeta ? (
                          <span className="cell-sub">{sourceMeta}</span>
                        ) : null}
                      </div>
                    </td>
                    <td>
                      <Badge tone="muted" mono>
                        {streamKindLabel(entry.kind)}
                      </Badge>
                    </td>
                    <td>
                      <div className="cell-inline">
                        {entry.status !== null ? (
                          <Badge tone={statusTone(entry.status)} mono>
                            {entry.status}
                          </Badge>
                        ) : null}
                        {entry.err_class !== "none" ? (
                          <Badge tone={errorClassTone(entry.err_class)} mono>
                            {entry.err_class}
                          </Badge>
                        ) : entry.status === null ? (
                          <span className="cell-sub">—</span>
                        ) : null}
                      </div>
                    </td>
                    <td className="num">
                      {entry.ttft_ms !== null ||
                      entry.total_ms !== null ||
                      entry.bytes !== null ? (
                        <div className="log-metrics">
                          {entry.ttft_ms !== null ? (
                            <span title="Time to first token / byte">
                              ttft {formatLatencyMs(entry.ttft_ms)}
                            </span>
                          ) : null}
                          {entry.total_ms !== null ? (
                            <span title="Total duration">
                              {formatLatencyMs(entry.total_ms)}
                            </span>
                          ) : null}
                          {entry.bytes !== null ? (
                            <span>{formatBytes(entry.bytes)}</span>
                          ) : null}
                        </div>
                      ) : (
                        <span className="cell-sub">—</span>
                      )}
                    </td>
                    <td className="log-msg">
                      <span>{entry.message}</span>
                      {entry.req_id ? (
                        <span className="cell-sub"> [{entry.req_id}]</span>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {diagnosticBundle ? (
        <DiagnosticDrawer
          bundle={diagnosticBundle}
          onClose={() => setDiagnosticBundle(null)}
        />
      ) : null}
    </div>
  );
}
