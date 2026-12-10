import {
  Badge,
  EmptyState,
  MetaText,
  SectionHeader,
  StatusDot,
} from "./Primitives.tsx";
import { formatContextWindow } from "../lib/format.ts";
import type { ModelContractView } from "../types/cardo.ts";

const MODEL_COLS = [
  "Logical Alias",
  "Upstream Target",
  "Context / Max Out",
  "Effort Policy",
  "Rate & Budget",
  "Phase Note",
];

export interface AiConnectModelsTableProps {
  contracts: ModelContractView[];
}

export function AiConnectModelsTable({ contracts }: AiConnectModelsTableProps) {
  return (
    <section class="section-block">
      <SectionHeader
        title="Logical Model Northbound Contracts"
        count={contracts.length}
      />

      {contracts.length === 0 ? (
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
              {contracts.map((mc) => (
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
                  <td class="cell-sub" data-label="Phase Note">
                    {mc.phase_note || "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
