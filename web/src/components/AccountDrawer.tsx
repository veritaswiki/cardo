/**
 * 我在解决什么问题？
 * 将多租户工作空间切换/创建/邀请加入、RBAC 成员治理、Scoped API Token 签发吊销、
 * 工作空间独立资源编辑以及活跃会话吊销全部收敛进单一宽滑出抽屉，守护四页主控制台极简克制。
 */

import type { JSX } from "preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  deleteWorkspaceMember,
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
  postJoinWorkspace,
  postLogout,
  postSwitchWorkspace,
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
import { EmptyState, InlineBanner, MetaText, SectionHeader } from "./Primitives.tsx";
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

import {
  Field,
  ROLES,
  Row,
  SecretCallout,
  TABS,
  onVal,
  slugify,
} from "./AccountDrawerPrimitives.tsx";
import { AccountResourcesTab } from "./AccountResourcesTab.tsx";
import { AccountTokensTab } from "./AccountTokensTab.tsx";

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
        <AccountTokensTab
          wsId={wsId}
          canMint={canMint}
          loading={loading}
          busy={busy}
          newTok={newTok}
          setNewTok={setNewTok}
          copiedKey={copiedKey}
          copy={copy}
          tokName={tokName}
          setTokName={setTokName}
          tokExp={tokExp}
          setTokExp={setTokExp}
          tokScopes={tokScopes}
          setTokScopes={setTokScopes}
          tokRoutes={tokRoutes}
          setTokRoutes={setTokRoutes}
          tokens={tokens}
          setTokens={setTokens}
          run={run}
          confirmId={confirmId}
          setConfirmId={setConfirmId}
          setError={setError}
          setNotice={setNotice}
        />
      ) : null}

      {tab === "resources" ? (
        <AccountResourcesTab
          wsId={wsId}
          canEdit={canEdit}
          loading={loading}
          busy={busy}
          svcGrp={svcGrp}
          setSvcGrp={setSvcGrp}
          svcName={svcName}
          setSvcName={setSvcName}
          svcUrl={svcUrl}
          setSvcUrl={setSvcUrl}
          stagePortalService={stagePortalService}
          parsedRes={parsedRes}
          resDirty={resDirty}
          jsonText={jsonText}
          setJsonText={setJsonText}
          savedJson={savedJson}
          setSavedJson={setSavedJson}
          sessions={sessions}
          setSessions={setSessions}
          wsNames={wsNames}
          run={run}
          setNotice={setNotice}
          onSessionChange={onSessionChange}
          onClose={onClose}
          onResourcesUpdated={onResourcesUpdated}
        />
      ) : null}
    </Drawer>
  );
}
