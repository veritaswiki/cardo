/**
 * Workspace resources JSON editor and active sessions tab extracted from AccountDrawer.
 */

import type { JSX } from "preact";
import {
  deleteUserSession,
  fetchAuthSession,
  putWorkspaceResources,
} from "../api/auth.ts";
import { formatRelativeTime } from "../lib/format.ts";
import type {
  AuthSessionState,
  UserSessionView,
  WorkspaceResourcesDoc,
} from "../types/auth.ts";
import { Field, Row, onVal } from "./AccountDrawerPrimitives.tsx";
import { Badge, EmptyState, InlineBanner, MetaText, SectionHeader } from "./Primitives.tsx";

export interface AccountResourcesTabProps {
  wsId: string | null;
  canEdit: boolean;
  loading: boolean;
  busy: boolean;
  svcGrp: string;
  setSvcGrp: (v: string) => void;
  svcName: string;
  setSvcName: (v: string) => void;
  svcUrl: string;
  setSvcUrl: (v: string) => void;
  stagePortalService: (e: JSX.TargetedEvent<HTMLFormElement>) => void;
  parsedRes: { ok: true; doc: WorkspaceResourcesDoc } | { ok: false; error: string };
  resDirty: boolean;
  jsonText: string;
  setJsonText: (v: string) => void;
  savedJson: string;
  setSavedJson: (v: string) => void;
  sessions: UserSessionView[];
  setSessions: (updater: (prev: UserSessionView[]) => UserSessionView[]) => void;
  wsNames: Map<string, string>;
  run: (fn: () => Promise<void>, fallback: string) => Promise<void>;
  setNotice: (msg: string | null) => void;
  onSessionChange: (nextSession: AuthSessionState) => void;
  onClose: () => void;
  onResourcesUpdated?: () => void;
}

export function AccountResourcesTab({
  wsId,
  canEdit,
  loading,
  busy,
  svcGrp,
  setSvcGrp,
  svcName,
  setSvcName,
  svcUrl,
  setSvcUrl,
  stagePortalService,
  parsedRes,
  resDirty,
  jsonText,
  setJsonText,
  savedJson,
  setSavedJson,
  sessions,
  setSessions,
  wsNames,
  run,
  setNotice,
  onSessionChange,
  onClose,
  onResourcesUpdated,
}: AccountResourcesTabProps) {
  return (
        <>
          {canEdit ? (
            <section class="section-block">
              <SectionHeader title="Quick add portal service" />
              <form class="account-panel" onSubmit={stagePortalService}>
                <div class="account-form-grid">
                  <Field id="cardo-svc-grp" label="Group">
                    <input id="cardo-svc-grp" type="text" class="control-input" placeholder="Workspace Services" value={svcGrp} onInput={onVal(setSvcGrp)} />
                  </Field>
                  <Field id="cardo-svc-name" label="Service name">
                    <input id="cardo-svc-name" type="text" class="control-input" placeholder="Grafana or Docs" value={svcName} onInput={onVal(setSvcName)} />
                  </Field>
                </div>
                <Field id="cardo-svc-url" label="Target URL">
                  <input id="cardo-svc-url" type="url" class="control-input mono" placeholder="http://127.0.0.1:8080" value={svcUrl} onInput={onVal(setSvcUrl)} spellcheck={false} />
                </Field>
                <div class="section-actions">
                  <button type="submit" class="btn btn-sm" disabled={!parsedRes.ok}>Stage service</button>
                </div>
              </form>
            </section>
          ) : (
            <MetaText tone="muted">Viewer role has read-only access to workspace resources.</MetaText>
          )}

          <section class="section-block">
            <SectionHeader
              title="Workspace resources JSON"
              count={loading ? "..." : undefined}
              actions={parsedRes.ok ? <MetaText tone={resDirty ? "warn" : "ok"}>{resDirty ? "Unsaved changes" : "Valid JSON"}</MetaText> : <MetaText tone="crit">Invalid JSON</MetaText>}
            />
            {parsedRes.ok ? (
              <div class="account-resource-summary mono num">
                <span>Groups {parsedRes.doc.portal_groups.length}</span>
                <span>Upstreams {parsedRes.doc.ai_upstreams.length}</span>
                <span>MCP {parsedRes.doc.mcp_profiles.length}</span>
                <span>Models {parsedRes.doc.model_contracts.length}</span>
                <span>Nodes {parsedRes.doc.nodes.length}</span>
                <span>Routes {parsedRes.doc.ingress_routes.length}</span>
              </div>
            ) : (
              <InlineBanner tone="crit" role="alert"><span class="mono">{parsedRes.error}</span></InlineBanner>
            )}
            <textarea class="yaml-textarea account-json-editor" aria-label="Workspace resources JSON document" value={jsonText} readOnly={!canEdit} onInput={onVal(setJsonText)} spellcheck={false} />
            {canEdit ? (
              <div class="section-actions">
                <button
                  type="button"
                  class="btn btn-primary btn-sm"
                  disabled={busy || !parsedRes.ok || !resDirty}
                  onClick={() => wsId && parsedRes.ok && void run(async () => {
                    const fmt = JSON.stringify((await putWorkspaceResources(wsId, parsedRes.doc)).data, null, 2);
                    setSavedJson(fmt);
                    setJsonText(fmt);
                    setNotice("Workspace resources saved.");
                    onResourcesUpdated?.();
                  }, "Failed to save resources.")}
                >
                  {busy ? "Saving..." : "Save resources"}
                </button>
                <button type="button" class="btn btn-ghost btn-sm" disabled={!parsedRes.ok} onClick={() => parsedRes.ok && setJsonText(JSON.stringify(parsedRes.doc, null, 2))}>Format</button>
                <button type="button" class="btn btn-ghost btn-sm" disabled={!resDirty} onClick={() => setJsonText(savedJson)}>Reset</button>
              </div>
            ) : null}
          </section>

          <section class="section-block">
            <SectionHeader title="Active sessions" count={loading ? "..." : sessions.length} />
            {sessions.length === 0 && !loading ? (
              <EmptyState text="No active sessions recorded." />
            ) : (
              <div class="account-list">
                {sessions.map((s) => {
                  const ua = s.user_agent?.trim();
                  return (
                    <Row
                      key={s.id}
                      entity="session"
                      id={s.id}
                      actions={
                        <button
                          type="button"
                          class="btn btn-sm btn-danger"
                          disabled={busy}
                          onClick={() => void run(async () => {
                            await deleteUserSession(s.id);
                            if (s.current) {
                              onSessionChange((await fetchAuthSession()).data);
                              onClose();
                              return;
                            }
                            setSessions((p) => p.filter((x) => x.id !== s.id));
                            setNotice("Session revoked.");
                          }, "Failed to revoke session.")}
                        >
                          {s.current ? "Sign out" : "Revoke"}
                        </button>
                      }
                    >
                      <span class="cell-inline">
                        <span class="cell-primary nowrap">{ua ? (ua.length > 72 ? `${ua.slice(0, 69)}...` : ua) : "Browser session"}</span>
                        {s.current ? <Badge tone="ok">Current</Badge> : null}
                      </span>
                      <MetaText tone="muted" mono>
                        seen {formatRelativeTime(s.last_seen_at)} · {wsNames.get(s.active_workspace_id) ?? s.active_workspace_id}
                      </MetaText>
                    </Row>
                  );
                })}
              </div>
            )}
          </section>
        </>
  );
}
