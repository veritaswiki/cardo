import { useCallback, useEffect, useMemo, useState } from "preact/hooks";
import { fetchAuthSession, postSwitchWorkspace } from "./api/auth.ts";
import {
  CACHE_KEYS,
  fetchHub,
  invalidateResourceCache,
  setActiveWorkspaceHeader,
} from "./api/client.ts";
import type { AccountDrawerProps } from "./components/AccountDrawer.tsx";
import type { AuthGateProps } from "./components/AuthGate.tsx";
import {
  CommandPalette,
  isEditableTarget,
} from "./components/CommandPalette.tsx";
import {
  CardoMark,
  MoonIcon,
  RefreshIcon,
  SearchIcon,
  SunIcon,
} from "./components/Icons.tsx";
import { Kbd, StatusDot, ViewSkeleton } from "./components/Primitives.tsx";
import {
  type AccountDrawerSection,
  WorkspaceSwitcher,
} from "./components/WorkspaceSwitcher.tsx";
import { buildPaletteItems } from "./lib/appPalette.ts";
import {
  PAGES,
  THEME_STORAGE_KEY,
  consumeAuthErrorParam,
  loadAccountDrawer,
  loadAiConnectView,
  loadAuthGate,
  pageToPath,
  prefetchPageData,
  readInitialTheme,
  resolvePageRoute,
  useLazyComponent,
  type PageId,
  type ResolvedRoute,
  type ThemeMode,
} from "./lib/appRouting.ts";
import { severityTone } from "./lib/format.ts";
import { getCachedResource, useResource } from "./lib/useResource.ts";
import type { AuthSessionState } from "./types/auth.ts";
import type { AiConnectSnapshot, HubSnapshot, NetworkSnapshot } from "./types/cardo.ts";
import type { AiConnectViewProps } from "./views/AiConnectView.tsx";
import { HubView } from "./views/HubView.tsx";
import { LogsView } from "./views/LogsView.tsx";
import { NetworkView } from "./views/NetworkView.tsx";

export { pageToPath, resolvePageRoute, type PageId, type ResolvedRoute };

interface ConsoleShellProps {
  theme: ThemeMode;
  toggleTheme: () => void;
  authState: AuthSessionState | null;
  wsSwitching: boolean;
  refreshSeq: number;
  onManualRefresh: () => void;
  onSwitchWorkspace: (workspaceId: string) => void | Promise<void>;
  onOpenAccount: (
    section?: AccountDrawerSection,
    focusCreate?: boolean,
  ) => void;
  onOpenSignIn: () => void;
}

function ConsoleShell({
  theme,
  toggleTheme,
  authState,
  wsSwitching,
  refreshSeq,
  onManualRefresh,
  onSwitchWorkspace,
  onOpenAccount,
  onOpenSignIn,
}: ConsoleShellProps) {
  const [page, setPage] = useState<PageId>(
    () =>
      resolvePageRoute(window.location.pathname, window.location.hash).page,
  );
  const [paletteOpen, setPaletteOpen] = useState<boolean>(false);
  const [paletteVersion, setPaletteVersion] = useState<number>(0);
  const [focusNodeId, setFocusNodeId] = useState<string | null>(null);
  const [autoExportDiagnostics, setAutoExportDiagnostics] =
    useState<boolean>(false);

  const LazyAiConnectView = useLazyComponent<AiConnectViewProps>(
    page === "ai-connect",
    loadAiConnectView,
  );

  useEffect(() => {
    const syncFromLocation = () => {
      const resolved = resolvePageRoute(
        window.location.pathname,
        window.location.hash,
      );
      setPage(resolved.page);
      if (resolved.needsNormalization) {
        window.history.replaceState(
          null,
          "",
          `${resolved.canonicalPath}${window.location.search}`,
        );
      }
    };
    syncFromLocation();
    window.addEventListener("popstate", syncFromLocation);
    window.addEventListener("hashchange", syncFromLocation);
    return () => {
      window.removeEventListener("popstate", syncFromLocation);
      window.removeEventListener("hashchange", syncFromLocation);
    };
  }, []);

  const {
    data: hubSnapshot,
    loading: hubLoading,
    refreshing: hubRefreshing,
    error: hubError,
  } = useResource<HubSnapshot>(
    (signal) => fetchHub(signal).then((res) => res.data),
    {
      cacheKey: CACHE_KEYS.hub,
      refreshSeq,
      pollIntervalMs: 15000,
      errorFallback: "Failed to load Cardo hub status",
    },
  );

  const selectPage = useCallback((next: PageId) => {
    setPage(next);
    const target = pageToPath(next);
    if (window.location.pathname !== target || window.location.hash !== "") {
      window.history.pushState({ page: next }, "", target);
    }
  }, []);

  useEffect(() => {
    if (!paletteOpen) return;
    let active = true;
    const warmers: Promise<unknown>[] = [];
    if (!getCachedResource<NetworkSnapshot>(CACHE_KEYS.network)) {
      warmers.push(prefetchPageData("network"));
    }
    if (!getCachedResource<AiConnectSnapshot>(CACHE_KEYS.aiConnect)) {
      warmers.push(prefetchPageData("ai-connect"));
    }
    if (warmers.length > 0) {
      void Promise.all(warmers).then(() => {
        if (active) setPaletteVersion((v) => v + 1);
      });
    }
    return () => {
      active = false;
    };
  }, [paletteOpen]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing) return;
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
        return;
      }
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (paletteOpen || isEditableTarget(e.target)) return;
      if (document.querySelector('[role="dialog"]')) return;

      const k = e.key.toLowerCase();
      if (k === "1" || k === "2" || k === "3" || k === "4") {
        e.preventDefault();
        const target = PAGES[Number(k) - 1];
        if (target) selectPage(target.id);
      } else if (k === "/") {
        e.preventDefault();
        const searchEl =
          document.querySelector<HTMLInputElement>("[data-cardo-search]");
        if (searchEl) {
          searchEl.focus();
          searchEl.select();
        } else {
          setPaletteOpen(true);
        }
      } else if (k === "r") {
        e.preventDefault();
        onManualRefresh();
      } else if (k === "t") {
        e.preventDefault();
        toggleTheme();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [paletteOpen, selectPage, onManualRefresh, toggleTheme]);

  const paletteItems = useMemo(
    () =>
      buildPaletteItems({
        hubSnapshot,
        theme,
        paletteVersion,
        authState,
        selectPage,
        onManualRefresh,
        toggleTheme,
        onOpenAccount,
        onOpenSignIn,
        setAutoExportDiagnostics,
        setFocusNodeId,
      }),
    [
      hubSnapshot,
      theme,
      paletteVersion,
      authState,
      selectPage,
      onManualRefresh,
      toggleTheme,
      onOpenAccount,
      onOpenSignIn,
    ],
  );

  const overall = hubSnapshot?.overall ?? "unknown";
  const activeStreams = hubSnapshot?.active_streams ?? 0;
  const alertCount = hubSnapshot?.alerts.length ?? 0;
  const versionText = hubSnapshot ? `v${hubSnapshot.version}` : "v0.3.0";

  return (
    <>
      <header class="shell-header">
        <div class="shell-header-inner">
          <div class="shell-left">
            <div class="brand">
              <span class="brand-mark">
                <CardoMark size={16} />
              </span>
              <span class="brand-name">Cardo</span>
              <span class="brand-version">{versionText}</span>
            </div>

            <nav class="nav-tabs" aria-label="Primary navigation">
              {PAGES.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  class="nav-tab"
                  aria-current={page === item.id ? "page" : undefined}
                  onMouseEnter={() => void prefetchPageData(item.id)}
                  onFocus={() => void prefetchPageData(item.id)}
                  onClick={() => selectPage(item.id)}
                >
                  <span>{item.label}</span>
                  {item.id === "hub" && alertCount > 0 ? (
                    <span class="nav-tab-badge">{alertCount}</span>
                  ) : null}
                </button>
              ))}
            </nav>
          </div>

          <div class="shell-right">
            <button
              type="button"
              class="cmd-trigger"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open command palette"
              title="Command palette (⌘K / Ctrl+K)"
            >
              <SearchIcon size={13} />
              <span>Jump</span>
              <Kbd>⌘K</Kbd>
            </button>

            <div
              class="status-pill num"
              title={`Overall health: ${overall} · Active streams: ${activeStreams}`}
            >
              <span class="cell-inline">
                <StatusDot tone={severityTone(overall)} />
                <span>{overall}</span>
              </span>
              <span class="status-pill-sep" aria-hidden="true" />
              <span class="mono">
                {activeStreams} stream{activeStreams === 1 ? "" : "s"}
              </span>
            </div>

            <button
              type="button"
              class="icon-btn"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              title={`Switch to ${theme === "dark" ? "light" : "dark"} theme (t)`}
            >
              {theme === "dark" ? <SunIcon size={14} /> : <MoonIcon size={14} />}
            </button>

            <button
              type="button"
              class="icon-btn"
              onClick={onManualRefresh}
              disabled={hubRefreshing}
              aria-label="Refresh telemetry"
              title="Refresh telemetry (r)"
            >
              <RefreshIcon size={14} class={hubRefreshing ? "spin" : undefined} />
            </button>

            {authState?.authenticated && authState.user ? (
              <WorkspaceSwitcher
                session={authState}
                switching={wsSwitching}
                onSwitchWorkspace={onSwitchWorkspace}
                onOpenAccount={onOpenAccount}
              />
            ) : null}
          </div>
        </div>
      </header>

      <main
        class="shell-main"
        data-cardo-view={page}
        data-cardo-overall={overall}
      >
        {page === "hub" ? (
          <HubView
            snapshot={hubSnapshot}
            loading={hubLoading}
            error={hubError}
            onRetry={onManualRefresh}
          />
        ) : null}
        {page === "network" ? (
          <NetworkView
            refreshSeq={refreshSeq}
            focusNodeId={focusNodeId}
            onFocusNodeConsumed={() => setFocusNodeId(null)}
          />
        ) : null}
        {page === "ai-connect" ? (
          LazyAiConnectView ? (
            <LazyAiConnectView refreshSeq={refreshSeq} />
          ) : (
            <ViewSkeleton variant="ai-connect" />
          )
        ) : null}
        {page === "logs" ? (
          <LogsView
            refreshSeq={refreshSeq}
            autoExport={autoExportDiagnostics}
            onAutoExportConsumed={() => setAutoExportDiagnostics(false)}
          />
        ) : null}
      </main>

      <CommandPalette
        open={paletteOpen}
        items={paletteItems}
        onClose={() => setPaletteOpen(false)}
      />
    </>
  );
}

export function App() {
  const [theme, setTheme] = useState<ThemeMode>(readInitialTheme);
  const [refreshSeq, setRefreshSeq] = useState<number>(0);
  const [authChecked, setAuthChecked] = useState<boolean>(false);
  const [authState, setAuthState] = useState<AuthSessionState | null>(null);
  const [authInitialError, setAuthInitialError] = useState<string | null>(
    consumeAuthErrorParam,
  );
  const [manualAuthOpen, setManualAuthOpen] = useState<boolean>(false);
  const [wsSwitching, setWsSwitching] = useState<boolean>(false);
  const [accountOpen, setAccountOpen] = useState<boolean>(false);
  const [accountSection, setAccountSection] =
    useState<AccountDrawerSection>("workspaces");
  const [accountFocusCreate, setAccountFocusCreate] = useState<boolean>(false);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore restricted storage contexts.
    }
  }, [theme]);

  useEffect(() => {
    const ctrl = new AbortController();
    void fetchAuthSession(ctrl.signal)
      .then((res) => {
        if (ctrl.signal.aborted) return;
        setAuthState(res.data);
        setActiveWorkspaceHeader(res.data.active_workspace?.id ?? null);
      })
      .catch(() => {
        if (ctrl.signal.aborted) return;
        setAuthState(null);
        setActiveWorkspaceHeader(null);
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setAuthChecked(true);
      });
    return () => ctrl.abort();
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => (prev === "dark" ? "light" : "dark"));
  }, []);

  const handleManualRefresh = useCallback(() => {
    setRefreshSeq((n) => n + 1);
  }, []);

  const applySession = useCallback(
    (next: AuthSessionState, forceReload = false) => {
      const prevWsId = authState?.active_workspace?.id ?? null;
      const nextWsId = next.active_workspace?.id ?? null;
      const authChanged =
        (authState?.authenticated ?? false) !== next.authenticated;
      setAuthState(next);
      setActiveWorkspaceHeader(nextWsId);
      if (next.authenticated) {
        setManualAuthOpen(false);
        setAuthInitialError(null);
      }
      if (forceReload || authChanged || prevWsId !== nextWsId) {
        invalidateResourceCache();
        setRefreshSeq((n) => n + 1);
      }
    },
    [authState],
  );

  const handleSwitchWorkspace = useCallback(
    async (workspaceId: string) => {
      setWsSwitching(true);
      try {
        const res = await postSwitchWorkspace(workspaceId);
        applySession(res.data, true);
      } finally {
        setWsSwitching(false);
      }
    },
    [applySession],
  );

  const handleOpenAccount = useCallback(
    (section: AccountDrawerSection = "workspaces", focusCreate = false) => {
      setAccountSection(section);
      setAccountFocusCreate(focusCreate);
      setAccountOpen(true);
    },
    [],
  );

  const handleResourcesUpdated = useCallback(() => {
    invalidateResourceCache();
    setRefreshSeq((n) => n + 1);
  }, []);

  const showAuthGate = Boolean(
    authState &&
      ((authState.auth_required && !authState.authenticated) ||
        (manualAuthOpen && !authState.authenticated)),
  );

  const LazyAuthGate = useLazyComponent<AuthGateProps>(
    showAuthGate,
    loadAuthGate,
  );
  const LazyAccountDrawer = useLazyComponent<AccountDrawerProps>(
    Boolean(accountOpen && authState),
    loadAccountDrawer,
  );

  if (!authChecked) {
    return <div class="auth-shell" aria-busy="true" />;
  }

  if (showAuthGate && authState) {
    return (
      <div class="auth-shell">
        <div class="auth-theme-bar">
          {!authState.auth_required ? (
            <button
              type="button"
              class="btn btn-sm btn-ghost"
              onClick={() => setManualAuthOpen(false)}
            >
              Back to console
            </button>
          ) : null}
          <button
            type="button"
            class="icon-btn"
            onClick={toggleTheme}
            aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
            title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
          >
            {theme === "dark" ? <SunIcon size={14} /> : <MoonIcon size={14} />}
          </button>
        </div>
        {LazyAuthGate ? (
          <LazyAuthGate
            session={authState}
            initialError={authInitialError}
            onAuthenticated={(next) => applySession(next, true)}
          />
        ) : null}
      </div>
    );
  }

  return (
    <>
      <ConsoleShell
        theme={theme}
        toggleTheme={toggleTheme}
        authState={authState}
        wsSwitching={wsSwitching}
        refreshSeq={refreshSeq}
        onManualRefresh={handleManualRefresh}
        onSwitchWorkspace={handleSwitchWorkspace}
        onOpenAccount={handleOpenAccount}
        onOpenSignIn={() => setManualAuthOpen(true)}
      />

      {accountOpen && authState && LazyAccountDrawer ? (
        <LazyAccountDrawer
          open={accountOpen}
          session={authState}
          initialSection={accountSection}
          focusCreateWorkspace={accountFocusCreate}
          onClose={() => setAccountOpen(false)}
          onSessionChange={(next) => applySession(next, false)}
          onResourcesUpdated={handleResourcesUpdated}
        />
      ) : null}
    </>
  );
}
