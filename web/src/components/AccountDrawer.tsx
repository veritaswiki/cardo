/**
 * 我在解决什么问题？
 * 将多租户工作空间切换/创建/邀请加入、RBAC 成员治理、Scoped API Token 签发吊销、
 * 工作空间独立资源编辑以及活跃会话吊销全部收敛进单一宽滑出抽屉，守护四页主控制台极简克制。
 */

import type { ComponentChildren, JSX } from "preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  deleteUserSession,
  deleteWorkspaceMember,
  deleteWorkspaceToken,
  fetchAuthSession,
  fetchUserSessions,
  fetchWorkspaceInvites,
  fetchWorkspaceMembers,
  fetchWorkspaceResources,
  fetchWorkspaceTokens,
  parseWorkspaceResourcesJson,
  patchWorkspaceMemberRole,
  postCreateWorkspace,
  postCreateWorkspaceInvite,
  postCreateWorkspaceToken,
  postJoinWorkspace,
  postLogout,
  postSwitchWorkspace,
  putWorkspaceResources,
} from "../api/auth.ts";
import { formatRelativeTime } from "../lib/format.ts";
import { useCopyFeedback } from "../lib/useCopyFeedback.ts";
import {
  type ApiTokenCreated,
  type ApiTokenView,
  type AuthSessionState,
  type UserSessionView,
  type WorkspaceInviteCreated,
  type WorkspaceInviteView,
  type WorkspaceMemberView,
  type WorkspaceResourcesDoc,
  type WorkspaceRole,
  canEditResources,
  canManageTokens,
  canManageWorkspace,
  emptyWorkspaceResourcesDoc,
  workspaceRoleLabel,
} from "../types/auth.ts";
import { Drawer } from "./Drawer.tsx";
import { CheckIcon, CopyIcon } from "./Icons.tsx";
import { Badge, EmptyState, InlineBanner, MetaText, SectionHeader } from "./Primitives.tsx";
import type { AccountDrawerSection } from "./WorkspaceSwitcher.tsx";

export interface AccountDrawerProps {
  open: boolean;
  session: AuthSessionState;
  initialSection?: AccountDrawerSection;
  focusCreateWorkspace?: boolean;
  onClose: () => void;
  onSessionChange: (nextSession: AuthSessionState) => void;
  onResourcesUpdated?: () => void;
}

const TABS: ReadonlyArray<[AccountDrawerSection, string]> = [
  ["workspaces", "Workspaces"],
  ["members", "Members"],
  ["tokens", "API Tokens"],
  ["resources", "Resources"],
];
const ROLES: ReadonlyArray<Exclude<WorkspaceRole, "owner">> = ["admin", "member", "viewer"];
const SCOPES = ["mcp:read", "mcp:write", "models:invoke", "logs:read", "control:plan", "control:apply"] as const;
const EXPIRIES: ReadonlyArray<[string, string]> = [["", "No expiry"], ["7", "7 days"], ["30", "30 days"], ["90", "90 days"], ["365", "365 days"]];

const onVal =
  (set: (v: string) => void) =>
  (e: JSX.TargetedEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement, Event>) =>
    set(e.currentTarget.value);

const slugify = (raw: string, fallback: string) =>
  raw.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 48) || fallback;

function Field({ id, label, children }: { id?: string; label: string; children: ComponentChildren }) {
  return (
    <div class="auth-field">
      {id ? <label htmlFor={id} class="auth-label">{label}</label> : <span class="auth-label">{label}</span>}
      {children}
    </div>
  );
}

function Row({
  entity,
  id,
  actions,
  children,
}: {
  entity: string;
  id: string;
  actions?: ComponentChildren;
  children: ComponentChildren;
}) {
  return (
    <div class="account-row" data-cardo-entity={entity} data-cardo-id={id}>
      <div class="account-row-main">{children}</div>
      {actions ? <div class="account-row-actions">{actions}</div> : null}
    </div>
  );
}

function SecretCallout({
  title,
  note,
  value,
  copied,
  label,
  onCopy,
  onDismiss,
}: {
  title: string;
  note?: string;
  value: string;
  copied: boolean;
  label: string;
  onCopy: () => void;
  onDismiss: () => void;
}) {
  return (
    <div class="secret-callout" role="status">
      <div class="pane-head">
        <span class="cell-primary">{title}</span>
        <button type="button" class="btn btn-ghost btn-sm" onClick={onDismiss}>Dismiss</button>
      </div>
      {note ? <span class="cell-sub">{note}</span> : null}
      <div class="secret-callout-row">
        <code class="secret-value mono">{value}</code>
        <button type="button" class="btn btn-sm" onClick={onCopy}>
          {copied ? <><CheckIcon size={13} />Copied</> : <><CopyIcon size={13} />{label}</>}
        </button>
      </div>
    </div>
  );
}

export function AccountDrawer({
  open,
  session,
  initialSection = "workspaces",
  focusCreateWorkspace = false,
  onClose,
  onSessionChange,
  onResourcesUpdated,
}: AccountDrawerProps) {
  const [tab, setTab] = useState<AccountDrawerSection>(initialSection);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [confirmId, setConfirmId] = useState<string | null>(null);

  const [wsName, setWsName] = useState("");
  const [wsSlug, setWsSlug] = useState("");
  const [joinCode, setJoinCode] = useState("");
  const createRef = useRef<HTMLInputElement | null>(null);
  const mountedRef = useRef<boolean>(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const [members, setMembers] = useState<WorkspaceMemberView[]>([]);
  const [invites, setInvites] = useState<WorkspaceInviteView[]>([]);
  const [invRole, setInvRole] = useState<Exclude<WorkspaceRole, "owner">>("member");
  const [invUses, setInvUses] = useState("1");
  const [newInvite, setNewInvite] = useState<WorkspaceInviteCreated | null>(null);

  const [tokens, setTokens] = useState<ApiTokenView[]>([]);
  const [tokName, setTokName] = useState("");
  const [tokScopes, setTokScopes] = useState<string[]>(["mcp:read", "models:invoke"]);
  const [tokRoutes, setTokRoutes] = useState("");
  const [tokExp, setTokExp] = useState("90");
  const [newTok, setNewTok] = useState<ApiTokenCreated | null>(null);

  const emptyJson = useMemo(() => JSON.stringify(emptyWorkspaceResourcesDoc(), null, 2), []);
  const [savedJson, setSavedJson] = useState(emptyJson);
  const [jsonText, setJsonText] = useState(emptyJson);
  const [svcGrp, setSvcGrp] = useState("Workspace Services");
  const [svcName, setSvcName] = useState("");
  const [svcUrl, setSvcUrl] = useState("");
  const [sessions, setSessions] = useState<UserSessionView[]>([]);

  const { copiedKey, copyError, copy, clearCopyError } = useCopyFeedback();

  const user = session.user;
  const activeWs = session.active_workspace ?? session.workspaces[0] ?? null;
  const wsId = activeWs?.id ?? null;
  const canManage = activeWs ? canManageWorkspace(activeWs.role) : false;
  const canMint = activeWs ? canManageTokens(activeWs.role) : false;
  const canEdit = activeWs ? canEditResources(activeWs.role) : false;

  useEffect(() => {
    if (!open) return;
    setTab(initialSection);
    setError(null);
    setNotice(null);
    setConfirmId(null);
    if (initialSection === "workspaces" && focusCreateWorkspace) {
      window.requestAnimationFrame(() => createRef.current?.focus());
    }
  }, [open, initialSection, focusCreateWorkspace]);

  useEffect(() => {
    if (!open) {
      setNewTok(null);
      setNewInvite(null);
    }
  }, [open, wsId]);

  useEffect(() => {
    if (!open || !wsId || tab === "workspaces") return undefined;
    const ctrl = new AbortController();
    setLoading(true);
    setError(null);
    const task: Promise<unknown> =
      tab === "members"
        ? Promise.all([
            fetchWorkspaceMembers(wsId, ctrl.signal).then((r) => !ctrl.signal.aborted && setMembers(r.data)),
            canManage
              ? fetchWorkspaceInvites(wsId, ctrl.signal).then((r) => !ctrl.signal.aborted && setInvites(r.data))
              : Promise.resolve(setInvites([])),
          ])
        : tab === "tokens"
          ? fetchWorkspaceTokens(wsId, ctrl.signal).then((r) => !ctrl.signal.aborted && setTokens(r.data))
          : Promise.all([
              fetchWorkspaceResources(wsId, ctrl.signal).then((r) => {
                if (ctrl.signal.aborted) return;
                const fmt = JSON.stringify(r.data, null, 2);
                setSavedJson(fmt);
                setJsonText(fmt);
              }),
              fetchUserSessions(ctrl.signal)
                .then((r) => !ctrl.signal.aborted && setSessions(r.data))
                .catch(() => !ctrl.signal.aborted && setSessions([])),
            ]);
    void task
      .catch((err: unknown) => !ctrl.signal.aborted && setError(err instanceof Error ? err.message : "Failed to load data."))
      .finally(() => !ctrl.signal.aborted && setLoading(false));
    return () => ctrl.abort();
  }, [open, tab, wsId, canManage]);

  const parsedRes = useMemo(() => parseWorkspaceResourcesJson(jsonText), [jsonText]);
  const resDirty = jsonText !== savedJson;

  if (!open) return null;

  async function run(fn: () => Promise<void>, fallback: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await fn();
    } catch (err) {
      if (mountedRef.current) {
        setError(err instanceof Error ? err.message : fallback);
      }
    } finally {
      if (mountedRef.current) {
        setBusy(false);
      }
    }
  }

  function stagePortalService(e: JSX.TargetedEvent<HTMLFormElement, Event>) {
    e.preventDefault();
    const name = svcName.trim();
    const url = svcUrl.trim();
    const title = svcGrp.trim() || "Workspace Services";
    if (!name || !url) return setError("Provide both a service name and URL.");
    if (!parsedRes.ok) return setError("Fix JSON syntax errors first.");
    const doc: WorkspaceResourcesDoc = {
      ...parsedRes.doc,
      portal_groups: parsedRes.doc.portal_groups.map((g) => ({ ...g, services: [...g.services] })),
    };
    const gid = slugify(title, "workspace");
    let grp = doc.portal_groups.find((g) => g.id === gid || g.title.toLowerCase() === title.toLowerCase());
    if (!grp) {
      grp = { id: gid, title, services: [] };
      doc.portal_groups.push(grp);
    }
    const used = new Set(doc.portal_groups.flatMap((g) => g.services.map((s) => s.id)));
    const base = slugify(name, "service");
    let sid = base;
    for (let n = 2; used.has(sid); n += 1) sid = `${base}-${n}`;
    const low = url.toLowerCase();
    const urlField =
      low.startsWith("http://127.0.0.1") || low.startsWith("http://localhost") || low.startsWith("http://[::1]")
        ? { local_url: url }
        : low.includes(".ts.net") || low.includes("://100.64.")
          ? { tailnet_url: url }
          : { public_url: url };
    grp.services.push({ id: sid, name, ...urlField });
    setJsonText(JSON.stringify(doc, null, 2));
    setSvcName("");
    setSvcUrl("");
    setError(null);
    setNotice(`Staged "${name}". Click Save resources to apply.`);
  }

  const wsNames = new Map(session.workspaces.map((w) => [w.id, w.name]));

  return (
    <Drawer
      title={user?.display_name || user?.username || "Account & Workspace"}
      subtitle={activeWs ? `${activeWs.name} · ${workspaceRoleLabel(activeWs.role)}${user ? ` · @${user.username}` : ""}` : user ? `@${user.username}` : "Account"}
      titleSuffix={user?.is_superadmin ? <MetaText tone="accent">Superadmin</MetaText> : null}
      width="wide"
      closeLabel="Close account drawer"
      entity="account-drawer"
      entityId={activeWs?.id}
      onClose={onClose}
    >
      <div class="segment-group account-tabs" role="tablist" aria-label="Account sections">
        {TABS.map(([id, label]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={tab === id}
            class={`segment-btn${tab === id ? " segment-btn-active" : ""}`}
            onClick={() => { setTab(id); setError(null); setNotice(null); setConfirmId(null); }}
          >
            {label}
          </button>
        ))}
      </div>

      {error ? <InlineBanner tone="crit" role="alert" onDismiss={() => setError(null)}><span>{error}</span></InlineBanner> : null}
      {copyError ? <InlineBanner tone="crit" role="alert" onDismiss={clearCopyError}><span>{copyError}</span></InlineBanner> : null}
      {notice ? <InlineBanner tone="ok" role="status" onDismiss={() => setNotice(null)}><span>{notice}</span></InlineBanner> : null}

      {tab === "workspaces" ? (
        <>
          {user ? (
            <div class="account-identity-bar">
              <div class="cell-stack">
                <span class="cell-primary nowrap">{user.display_name || user.username}</span>
                <MetaText tone="muted" mono>
                  @{user.username}{user.email ? ` · ${user.email}` : ""}{user.providers.length > 0 ? ` · ${user.providers.join(", ")}` : ""}
                </MetaText>
              </div>
              <button
                type="button"
                class="btn btn-sm btn-ghost"
                disabled={busy}
                onClick={() => void run(async () => { onSessionChange((await postLogout()).data); onClose(); }, "Sign out failed.")}
              >
                Sign out
              </button>
            </div>
          ) : null}

          <section class="section-block">
            <SectionHeader title="Your workspaces" count={session.workspaces.length} />
            {session.workspaces.length === 0 ? (
              <EmptyState text="No workspaces attached to this account." />
            ) : (
              <div class="account-list">
                {session.workspaces.map((ws) => (
                  <Row
                    key={ws.id}
                    entity="workspace"
                    id={ws.id}
                    actions={
                      ws.id === wsId ? (
                        <MetaText tone="ok">Active</MetaText>
                      ) : (
                        <button
                          type="button"
                          class="btn btn-sm"
                          disabled={busy}
                          onClick={() => void run(async () => {
                            const r = await postSwitchWorkspace(ws.id);
                            onSessionChange(r.data);
                            setNotice(`Switched to ${r.data.active_workspace?.name ?? "workspace"}.`);
                          }, "Failed to switch workspace.")}
                        >
                          Switch
                        </button>
                      )
                    }
                  >
                    <span class="cell-primary nowrap">{ws.name}</span>
                    <MetaText tone="muted" mono>
                      {ws.is_personal ? "personal" : "team"} · {ws.slug} · {ws.role} · {ws.member_count} {ws.member_count === 1 ? "member" : "members"}
                    </MetaText>
                  </Row>
                ))}
              </div>
            )}
          </section>

          <section class="section-block">
            <SectionHeader title="Create team workspace" />
            <form
              class="account-panel"
              onSubmit={(e) => {
                e.preventDefault();
                const name = wsName.trim();
                if (!name) return setError("Workspace name is required.");
                void run(async () => {
                  const c = await postCreateWorkspace({ name, slug: wsSlug.trim() || undefined });
                  onSessionChange((await postSwitchWorkspace(c.data.id)).data);
                  setWsName("");
                  setWsSlug("");
                  setNotice(`Created ${c.data.name}.`);
                }, "Failed to create workspace.");
              }}
            >
              <div class="account-form-grid">
                <Field id="cardo-ws-name" label="Workspace name">
                  <input ref={createRef} id="cardo-ws-name" type="text" class="control-input" placeholder="Platform operations" value={wsName} onInput={onVal(setWsName)} required />
                </Field>
                <Field id="cardo-ws-slug" label="Slug (optional)">
                  <input id="cardo-ws-slug" type="text" class="control-input mono" placeholder="platform-ops" value={wsSlug} onInput={onVal(setWsSlug)} spellcheck={false} />
                </Field>
              </div>
              <div class="section-actions">
                <button type="submit" class="btn btn-primary btn-sm" disabled={busy}>{busy ? "Creating..." : "Create workspace"}</button>
              </div>
            </form>
          </section>

          <section class="section-block">
            <SectionHeader title="Join via invite code" />
            <form
              class="account-inline-form"
              onSubmit={(e) => {
                e.preventDefault();
                const code = joinCode.trim();
                if (!code) return setError("Paste a workspace invite code.");
                void run(async () => {
                  const j = await postJoinWorkspace(code);
                  onSessionChange((await postSwitchWorkspace(j.data.id)).data);
                  setJoinCode("");
                  setNotice(`Joined ${j.data.name}.`);
                }, "Failed to join workspace.");
              }}
            >
              <input type="text" class="control-input mono" aria-label="Workspace invite code" placeholder="Paste invite code" value={joinCode} onInput={onVal(setJoinCode)} spellcheck={false} />
              <button type="submit" class="btn btn-sm" disabled={busy}>Join workspace</button>
            </form>
          </section>
        </>
      ) : null}

      {tab === "members" ? (
        <>
          {newInvite ? (
            <SecretCallout
              title={`Invite code created (${newInvite.invite.role})`}
              value={newInvite.code}
              copied={copiedKey === "inv"}
              label="Copy code"
              onCopy={() => void copy(newInvite.code, "inv")}
              onDismiss={() => setNewInvite(null)}
            />
          ) : null}

          <section class="section-block">
            <SectionHeader title="Workspace members" count={loading ? "..." : members.length} />
            {members.length === 0 && !loading ? (
              <EmptyState text="No members found in this workspace." />
            ) : (
              <div class="account-list">
                {members.map((m) => {
                  const self = m.user_id === user?.id;
                  const mod = canManage && m.role !== "owner" && !self;
                  return (
                    <Row
                      key={m.user_id}
                      entity="member"
                      id={m.user_id}
                      actions={
                        mod ? (
                          confirmId === `m:${m.user_id}` ? (
                            <>
                              <button
                                type="button"
                                class="btn btn-sm btn-danger"
                                disabled={busy}
                                onClick={() => wsId && void run(async () => {
                                  await deleteWorkspaceMember(wsId, m.user_id);
                                  setMembers((p) => p.filter((x) => x.user_id !== m.user_id));
                                  setConfirmId(null);
                                  onSessionChange((await fetchAuthSession()).data);
                                  setNotice("Member removed.");
                                }, "Failed to remove member.")}
                              >
                                Confirm
                              </button>
                              <button type="button" class="btn btn-sm btn-ghost" disabled={busy} onClick={() => setConfirmId(null)}>Cancel</button>
                            </>
                          ) : (
                            <>
                              <select
                                class="control-select account-role-select"
                                aria-label={`Role for ${m.username}`}
                                value={m.role}
                                disabled={busy}
                                onChange={(e) => wsId && void run(async () => {
                                  const nextRole = e.currentTarget.value as WorkspaceRole;
                                  const r = await patchWorkspaceMemberRole(wsId, m.user_id, nextRole);
                                  setMembers((p) => p.map((x) => (x.user_id === m.user_id ? r.data : x)));
                                  setNotice(`Updated @${r.data.username} to ${nextRole}.`);
                                }, "Failed to update role.")}
                              >
                                {ROLES.map((r) => <option key={r} value={r}>{workspaceRoleLabel(r)}</option>)}
                              </select>
                              <button type="button" class="btn btn-sm btn-danger" disabled={busy} onClick={() => setConfirmId(`m:${m.user_id}`)}>Remove</button>
                            </>
                          )
                        ) : (
                          <MetaText tone={m.role === "owner" ? "accent" : "muted"} mono>{m.role}</MetaText>
                        )
                      }
                    >
                      <span class="cell-inline">
                        <span class="cell-primary nowrap">{m.display_name || m.username}</span>
                        {self ? <MetaText tone="accent">you</MetaText> : null}
                      </span>
                      <MetaText tone="muted" mono>
                        @{m.username}{m.email ? ` · ${m.email}` : ""} · joined {formatRelativeTime(m.joined_at)}
                      </MetaText>
                    </Row>
                  );
                })}
              </div>
            )}
          </section>

          {canManage ? (
            <section class="section-block">
              <SectionHeader title="Generate invite code" />
              <form
                class="account-panel"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (!wsId) return;
                  const maxUses = Number.parseInt(invUses, 10);
                  void run(async () => {
                    const r = await postCreateWorkspaceInvite(wsId, { role: invRole, max_uses: Number.isFinite(maxUses) && maxUses > 0 ? maxUses : 1 });
                    setNewInvite(r.data);
                    setInvites((p) => [r.data.invite, ...p]);
                  }, "Failed to generate invite.");
                }}
              >
                <div class="account-form-grid">
                  <Field id="cardo-inv-role" label="Assigned role">
                    <select id="cardo-inv-role" class="control-select" value={invRole} onChange={(e) => setInvRole(e.currentTarget.value as Exclude<WorkspaceRole, "owner">)}>
                      {ROLES.map((r) => <option key={r} value={r}>{workspaceRoleLabel(r)}</option>)}
                    </select>
                  </Field>
                  <Field id="cardo-inv-uses" label="Max uses">
                    <input id="cardo-inv-uses" type="number" min={1} max={100} class="control-input mono num" value={invUses} onInput={onVal(setInvUses)} />
                  </Field>
                </div>
                <div class="section-actions"><button type="submit" class="btn btn-primary btn-sm" disabled={busy}>Generate invite</button></div>
              </form>
              {invites.length > 0 ? (
                <div class="account-list">
                  {invites.map((inv) => (
                    <Row key={inv.id} entity="invite" id={inv.id}>
                      <span class="cell-primary mono">{inv.code_preview}</span>
                      <MetaText tone="muted" mono>{inv.role} · {inv.uses}/{inv.max_uses} uses · {formatRelativeTime(inv.created_at)}</MetaText>
                    </Row>
                  ))}
                </div>
              ) : null}
            </section>
          ) : (
            <MetaText tone="muted">Only owners and admins can invite or modify members.</MetaText>
          )}
        </>
      ) : null}

      {tab === "tokens" ? (
        <>
          {newTok ? (
            <SecretCallout
              title={`Copy your new API token (${newTok.token.name})`}
              note="Shown once. Store it in a 0600 secret file or password manager."
              value={newTok.secret}
              copied={copiedKey === "tok"}
              label="Copy token"
              onCopy={() => void copy(newTok.secret, "tok")}
              onDismiss={() => setNewTok(null)}
            />
          ) : null}

          {canMint ? (
            <section class="section-block">
              <SectionHeader title="Mint scoped API token" />
              <form
                class="account-panel"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (!wsId) return;
                  const name = tokName.trim();
                  if (!name) return setError("Token name is required.");
                  if (tokScopes.length === 0) return setError("Select at least one scope.");
                  const routes = tokRoutes.split(",").map((r) => r.trim()).filter(Boolean);
                  const exp = tokExp === "" ? null : Number.parseInt(tokExp, 10);
                  void run(async () => {
                    const r = await postCreateWorkspaceToken(wsId, {
                      name,
                      scopes: tokScopes,
                      allowed_routes: routes.length > 0 ? routes : undefined,
                      expires_in_days: exp !== null && Number.isFinite(exp) ? exp : null,
                    });
                    setNewTok(r.data);
                    setTokens((p) => [r.data.token, ...p]);
                    setTokName("");
                    setTokRoutes("");
                  }, "Failed to mint API token.");
                }}
              >
                <div class="account-form-grid">
                  <Field id="cardo-tok-name" label="Token name">
                    <input id="cardo-tok-name" type="text" class="control-input" placeholder="MCP client or CI runner" value={tokName} onInput={onVal(setTokName)} required />
                  </Field>
                  <Field id="cardo-tok-exp" label="Expiration">
                    <select id="cardo-tok-exp" class="control-select" value={tokExp} onChange={onVal(setTokExp)}>
                      {EXPIRIES.map(([val, lbl]) => <option key={lbl} value={val}>{lbl}</option>)}
                    </select>
                  </Field>
                </div>
                <Field label="Scopes">
                  <div class="scope-grid" role="group" aria-label="Token scopes">
                    {SCOPES.map((sc) => {
                      const on = tokScopes.includes(sc);
                      return (
                        <button
                          key={sc}
                          type="button"
                          aria-pressed={on}
                          class={`client-tab mono${on ? " client-tab-active" : ""}`}
                          onClick={() => setTokScopes((p) => (p.includes(sc) ? p.filter((x) => x !== sc) : [...p, sc]))}
                        >
                          {sc}
                        </button>
                      );
                    })}
                  </div>
                </Field>
                <Field id="cardo-tok-routes" label="Allowed route prefixes (optional)">
                  <input id="cardo-tok-routes" type="text" class="control-input mono" placeholder="/mcp/nmem-readonly, /v1/" value={tokRoutes} onInput={onVal(setTokRoutes)} spellcheck={false} />
                </Field>
                <div class="section-actions">
                  <button type="submit" class="btn btn-primary btn-sm" disabled={busy}>{busy ? "Minting..." : "Mint API token"}</button>
                </div>
              </form>
            </section>
          ) : (
            <MetaText tone="muted">Viewer role cannot mint or revoke workspace API tokens.</MetaText>
          )}

          <section class="section-block">
            <SectionHeader title="Active API tokens" count={loading ? "..." : tokens.length} />
            {tokens.length === 0 && !loading ? (
              <EmptyState text="No API tokens minted for this workspace yet." />
            ) : (
              <div class="account-list">
                {tokens.map((tok) => (
                  <Row
                    key={tok.id}
                    entity="api-token"
                    id={tok.id}
                    actions={
                      canMint ? (
                        confirmId === `t:${tok.id}` ? (
                          <>
                            <button
                              type="button"
                              class="btn btn-sm btn-danger"
                              disabled={busy}
                              onClick={() => wsId && void run(async () => {
                                await deleteWorkspaceToken(wsId, tok.id);
                                setTokens((p) => p.filter((x) => x.id !== tok.id));
                                setConfirmId(null);
                                setNotice("API token revoked.");
                              }, "Failed to revoke token.")}
                            >
                              Confirm
                            </button>
                            <button type="button" class="btn btn-sm btn-ghost" disabled={busy} onClick={() => setConfirmId(null)}>Cancel</button>
                          </>
                        ) : (
                          <button type="button" class="btn btn-sm btn-danger" disabled={busy} onClick={() => setConfirmId(`t:${tok.id}`)}>Revoke</button>
                        )
                      ) : null
                    }
                  >
                    <span class="cell-inline">
                      <span class="cell-primary nowrap">{tok.name}</span>
                      <MetaText tone="accent" mono>
                        {tok.prefix.endsWith("...") ? tok.prefix : `${tok.prefix}...`}
                      </MetaText>
                    </span>
                    <MetaText tone="muted" mono>
                      {tok.scopes.join(" · ") || "no scopes"}{tok.allowed_routes.length > 0 ? ` · ${tok.allowed_routes.join(", ")}` : ""}
                    </MetaText>
                    <MetaText tone="muted" mono>
                      {tok.last_used_at ? `used ${formatRelativeTime(tok.last_used_at)}` : "never used"} · {formatRelativeTime(tok.created_at)}
                    </MetaText>
                  </Row>
                ))}
              </div>
            )}
          </section>
        </>
      ) : null}

      {tab === "resources" ? (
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
      ) : null}
    </Drawer>
  );
}
