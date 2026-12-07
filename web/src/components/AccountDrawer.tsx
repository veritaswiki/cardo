import { useEffect, useRef, useState } from "preact/hooks";
import {
  deleteUserSession,
  fetchAuthSession,
  fetchOperatorTokens,
  fetchUserSessions,
  postLogout,
} from "../api/auth.ts";
import { formatRelativeTime } from "../lib/format.ts";
import { useCopyFeedback } from "../lib/useCopyFeedback.ts";
import type {
  ApiTokenCreated,
  ApiTokenView,
  AuthSessionState,
  UserSessionView,
} from "../types/auth.ts";
import { Row, TABS } from "./AccountDrawerPrimitives.tsx";
import { AccountTokensTab } from "./AccountTokensTab.tsx";
import { Drawer } from "./Drawer.tsx";
import type { AccountDrawerSection } from "./OperatorAccountButton.tsx";
import { EmptyState, InlineBanner, MetaText, SectionHeader } from "./Primitives.tsx";

export interface AccountDrawerProps {
  open: boolean;
  session: AuthSessionState;
  initialSection?: AccountDrawerSection;
  onClose: () => void;
  onSessionChange: (nextSession: AuthSessionState) => void;
}

export function AccountDrawer({
  open,
  session,
  initialSection = "tokens",
  onClose,
  onSessionChange,
}: AccountDrawerProps) {
  const [tab, setTab] = useState<AccountDrawerSection>(initialSection);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [confirmId, setConfirmId] = useState<string | null>(null);

  const [tokens, setTokens] = useState<ApiTokenView[]>([]);
  const [tokName, setTokName] = useState("");
  const [tokScopes, setTokScopes] = useState<string[]>(["mcp:read", "models:invoke"]);
  const [tokRoutes, setTokRoutes] = useState("");
  const [tokExp, setTokExp] = useState("90");
  const [newTok, setNewTok] = useState<ApiTokenCreated | null>(null);
  const [sessions, setSessions] = useState<UserSessionView[]>([]);

  const mountedRef = useRef<boolean>(false);
  const mutationCtrlRef = useRef<AbortController | null>(null);
  const { copiedKey, copyError, copy, clearCopyError } = useCopyFeedback();

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      mutationCtrlRef.current?.abort();
      mutationCtrlRef.current = null;
    };
  }, []);

  useEffect(() => {
    setNewTok(null);
    if (!open) return;
    setTab(initialSection);
    setError(null);
    setNotice(null);
    setConfirmId(null);
    clearCopyError();
  }, [open, initialSection, clearCopyError]);

  useEffect(() => {
    if (!open || !session.authenticated) return undefined;
    const ctrl = new AbortController();
    setLoading(true);
    setError(null);
    const load =
      tab === "tokens"
        ? fetchOperatorTokens(ctrl.signal).then((r) => {
            if (!ctrl.signal.aborted) setTokens(r.data);
          })
        : fetchUserSessions(ctrl.signal).then((r) => {
            if (!ctrl.signal.aborted) setSessions(r.data);
          });
    void load
      .catch((err) => {
        if (!ctrl.signal.aborted) {
          setError(err instanceof Error ? err.message : "Failed to load account data.");
        }
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false);
      });
    return () => ctrl.abort();
  }, [open, session.authenticated, tab]);

  async function run(fn: (signal: AbortSignal) => Promise<void>, fallback: string) {
    mutationCtrlRef.current?.abort();
    const ctrl = new AbortController();
    mutationCtrlRef.current = ctrl;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await fn(ctrl.signal);
    } catch (err) {
      if (
        mountedRef.current &&
        !ctrl.signal.aborted &&
        !(err instanceof Error && err.name === "AbortError")
      ) {
        setError(err instanceof Error ? err.message : fallback);
      }
    } finally {
      if (mutationCtrlRef.current === ctrl) {
        mutationCtrlRef.current = null;
        if (mountedRef.current) setBusy(false);
      }
    }
  }

  if (!open) return null;
  const user = session.user;

  return (
    <Drawer
      onClose={onClose}
      title={user ? `${user.display_name || user.username}` : "Operator account"}
      subtitle={user ? `@${user.username}${user.email ? ` · ${user.email}` : ""}` : undefined}
      width="wide"
      entity="account-drawer"
      titleSuffix={
        <button
          type="button"
          class="btn btn-ghost btn-sm"
          disabled={busy}
          onClick={() =>
            void run(async (signal) => {
              const r = await postLogout(signal);
              if (!mountedRef.current || signal.aborted) return;
              onSessionChange(r.data);
              onClose();
            }, "Failed to sign out.")
          }
        >
          Sign out
        </button>
      }
    >
      <div class="segment-group account-tabs" role="tablist" aria-label="Operator account sections">
        {TABS.map(([id, label]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={tab === id}
            class={tab === id ? "segment-btn segment-btn-active" : "segment-btn"}
            onClick={() => {
              setTab(id);
              setError(null);
              setNotice(null);
              setConfirmId(null);
            }}
          >
            {label}
          </button>
        ))}
      </div>

      {error ? <InlineBanner tone="crit">{error}</InlineBanner> : null}
      {copyError ? <InlineBanner tone="crit">{copyError}</InlineBanner> : null}
      {notice ? <InlineBanner tone="ok">{notice}</InlineBanner> : null}

      {tab === "tokens" ? (
        <AccountTokensTab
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
      ) : (
        <section class="section-block">
          <SectionHeader title="Active sessions" count={sessions.length} />
          {loading && sessions.length === 0 ? (
            <MetaText tone="muted">Loading sessions...</MetaText>
          ) : sessions.length === 0 ? (
            <EmptyState text="No active sessions. Sign in again to start a new session." />
          ) : (
            <div class="account-list">
              {sessions.map((s) => (
                <Row
                  key={s.id}
                  entity="user-session"
                  id={s.id}
                  actions={
                    <button
                      type="button"
                      class="btn btn-ghost btn-sm"
                      disabled={busy}
                      onClick={() =>
                        void run(async (signal) => {
                          await deleteUserSession(s.id, signal);
                          if (!mountedRef.current || signal.aborted) return;
                          if (s.current) {
                            let nextSession: AuthSessionState = {
                              ...session,
                              authenticated: false,
                              user: null,
                            };
                            try {
                              const refreshed = await fetchAuthSession(signal);
                              nextSession = refreshed.data;
                            } catch {
                              nextSession = {
                                ...session,
                                authenticated: false,
                                user: null,
                              };
                            }
                            if (!mountedRef.current || signal.aborted) return;
                            onSessionChange(nextSession);
                            onClose();
                            return;
                          }
                          setSessions((p) => p.filter((x) => x.id !== s.id));
                          setNotice("Session revoked.");
                        }, "Failed to revoke session.")
                      }
                    >
                      {s.current ? "Sign out" : "Revoke"}
                    </button>
                  }
                >
                  <span class="cell-primary">
                    {s.current ? "Current session" : "Operator session"}
                  </span>
                  <span class="cell-sub mono">
                    {s.user_agent ? `${s.user_agent} · ` : ""}
                    last seen {formatRelativeTime(s.last_seen_at)} · expires{" "}
                    {formatRelativeTime(s.expires_at)}
                  </span>
                </Row>
              ))}
            </div>
          )}
        </section>
      )}
    </Drawer>
  );
}
