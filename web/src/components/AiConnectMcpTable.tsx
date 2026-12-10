import { LockIcon } from "./Icons.tsx";
import {
  Badge,
  EmptyState,
  MetaText,
  MicroBar,
  SectionHeader,
  StatusDot,
} from "./Primitives.tsx";
import { formatBytes, healthTone } from "../lib/format.ts";
import type { AiPipeProfileView } from "../types/cardo.ts";

export interface ToolPruningMetrics {
  reductionPct: number | null;
  exposedRatio: number | null;
}

export function computeToolPruningMetrics(
  upstreamToolCount: number | null,
  exposedToolCount: number,
): ToolPruningMetrics {
  if (
    upstreamToolCount === null ||
    !Number.isFinite(upstreamToolCount) ||
    !Number.isFinite(exposedToolCount) ||
    upstreamToolCount <= 0 ||
    exposedToolCount < 0
  ) {
    return { reductionPct: null, exposedRatio: null };
  }
  const reductionPct =
    upstreamToolCount > exposedToolCount
      ? Math.round(((upstreamToolCount - exposedToolCount) / upstreamToolCount) * 100)
      : null;
  const exposedRatio = Math.min(1, Math.max(0, exposedToolCount / upstreamToolCount));
  return { reductionPct, exposedRatio };
}

const MCP_COLS = [
  "Profile & Path",
  "Upstream / Auth",
  "Tool Pruning",
  "Guardrails",
  "Stripped & Injected Headers",
];

export interface AiConnectMcpTableProps {
  profiles: AiPipeProfileView[];
}

export function AiConnectMcpTable({ profiles }: AiConnectMcpTableProps) {
  return (
    <section class="section-block">
      <SectionHeader
        title="Virtual MCP Policy Gate"
        count={profiles.length}
      />

      {profiles.length === 0 ? (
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
              {profiles.map((prof) => {
                const up = prof.upstream_tool_count;
                const { reductionPct, exposedRatio } = computeToolPruningMetrics(
                  up,
                  prof.exposed_tool_count,
                );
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
  );
}
