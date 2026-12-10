import {
  diagnosticSnapshotFilename,
  formatDiagnosticSnapshot,
} from "../api/client.ts";
import { Drawer } from "./Drawer.tsx";
import { CheckIcon, CopyIcon, DownloadIcon } from "./Icons.tsx";
import { InlineBanner, KvItem } from "./Primitives.tsx";
import {
  formatBytes,
  formatLatencyMs,
  formatShortSha,
  streamKindLabel,
} from "../lib/format.ts";
import { useCopyFeedback } from "../lib/useCopyFeedback.ts";
import type { DiagnosticBundle, LogEntry } from "../types/cardo.ts";

export interface DiagnosticDrawerProps {
  bundle: DiagnosticBundle;
  onClose: () => void;
}

export interface LogEntryDrawerProps {
  entry: LogEntry;
  onClose: () => void;
}

export function DiagnosticDrawer({ bundle, onClose }: DiagnosticDrawerProps) {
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
    try {
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
    } finally {
      link.remove();
      URL.revokeObjectURL(url);
    }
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

export function LogEntryDrawer({ entry, onClose }: LogEntryDrawerProps) {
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
