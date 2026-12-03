import { useEffect, useState } from "react";
import { fetchHub } from "./api/client.ts";
import {
  CardoMark,
  MoonIcon,
  RefreshIcon,
  SunIcon,
} from "./components/Icons.tsx";
import { StatusDot } from "./components/Primitives.tsx";
import { severityTone } from "./lib/format.ts";
import { useResource } from "./lib/useResource.ts";
import type { HubSnapshot } from "./types/cardo.ts";
import { AiConnectView } from "./views/AiConnectView.tsx";
import { HubView } from "./views/HubView.tsx";
import { LogsView } from "./views/LogsView.tsx";
import { NetworkView } from "./views/NetworkView.tsx";

export type PageId = "hub" | "network" | "ai-connect" | "logs";
type ThemeMode = "dark" | "light";

export interface ResolvedRoute {
  page: PageId;
  canonicalPath: string;
  needsNormalization: boolean;
}

const PAGES: ReadonlyArray<{ id: PageId; label: string }> = [
  { id: "hub", label: "Hub" },
  { id: "network", label: "Network" },
  { id: "ai-connect", label: "AI Connect" },
  { id: "logs", label: "Logs" },
];

const THEME_STORAGE_KEY = "cardo-theme";

function isPageId(value: string): value is PageId {
  return (
    value === "hub" ||
    value === "network" ||
    value === "ai-connect" ||
    value === "logs"
  );
}

export function pageToPath(page: PageId): string {
  return page === "hub" ? "/" : `/${page}`;
}

/**
 * Resolves pathname SPA routes (`/`, `/network`, `/ai-connect`, `/logs`) while
 * retaining backward compatibility for legacy `#network` / `#/logs` hash URLs.
 */
export function resolvePageRoute(
  pathname: string,
  hash: string,
): ResolvedRoute {
  const hashSlug = hash.replace(/^#\/?/, "").replace(/\/+$/, "").toLowerCase();
  if (isPageId(hashSlug)) {
    return {
      page: hashSlug,
      canonicalPath: pageToPath(hashSlug),
      needsNormalization: true,
    };
  }

  const pathSlug = pathname.replace(/^\/+|\/+$/g, "").toLowerCase();
  if (isPageId(pathSlug)) {
    const canonicalPath = pageToPath(pathSlug);
    return {
      page: pathSlug,
      canonicalPath,
      needsNormalization: pathname !== canonicalPath,
    };
  }

  return {
    page: "hub",
    canonicalPath: "/",
    needsNormalization: false,
  };
}

function readInitialTheme(): ThemeMode {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // Ignore restricted storage contexts.
  }
  return "dark";
}

export function App() {
  const [page, setPage] = useState<PageId>(
    () =>
      resolvePageRoute(window.location.pathname, window.location.hash).page,
  );
  const [theme, setTheme] = useState<ThemeMode>(readInitialTheme);
  const [refreshSeq, setRefreshSeq] = useState<number>(0);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore restricted storage contexts.
    }
  }, [theme]);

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
      refreshSeq,
      pollIntervalMs: 15000,
      errorFallback: "Failed to load Cardo hub status",
    },
  );

  function selectPage(next: PageId) {
    setPage(next);
    const target = pageToPath(next);
    if (window.location.pathname !== target || window.location.hash !== "") {
      window.history.pushState({ page: next }, "", target);
    }
  }

  function handleManualRefresh() {
    setRefreshSeq((n) => n + 1);
  }

  function toggleTheme() {
    setTheme((prev) => (prev === "dark" ? "light" : "dark"));
  }

  const overall = hubSnapshot?.overall ?? "unknown";
  const activeStreams = hubSnapshot?.active_streams ?? 0;
  const alertCount = hubSnapshot?.alerts.length ?? 0;
  const versionText = hubSnapshot ? `v${hubSnapshot.version}` : "v0.1.0";

  return (
    <>
      <header className="shell-header">
        <div className="shell-header-inner">
          <div className="shell-left">
            <div className="brand">
              <span className="brand-mark">
                <CardoMark size={16} />
              </span>
              <span className="brand-name">Cardo</span>
              <span className="brand-version">{versionText}</span>
            </div>

            <nav className="nav-tabs" aria-label="Primary navigation">
              {PAGES.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  className="nav-tab"
                  aria-current={page === item.id ? "page" : undefined}
                  onClick={() => selectPage(item.id)}
                >
                  <span>{item.label}</span>
                  {item.id === "hub" && alertCount > 0 ? (
                    <span className="nav-tab-badge">{alertCount}</span>
                  ) : null}
                </button>
              ))}
            </nav>
          </div>

          <div className="shell-right">
            <div
              className="status-pill num"
              title={`Overall health: ${overall} · Active streams: ${activeStreams}`}
            >
              <span className="cell-inline">
                <StatusDot tone={severityTone(overall)} />
                <span>{overall}</span>
              </span>
              <span className="status-pill-sep" aria-hidden="true" />
              <span className="mono">
                {activeStreams} stream{activeStreams === 1 ? "" : "s"}
              </span>
            </div>

            <button
              type="button"
              className="icon-btn"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
            >
              {theme === "dark" ? <SunIcon size={14} /> : <MoonIcon size={14} />}
            </button>

            <button
              type="button"
              className="icon-btn"
              onClick={handleManualRefresh}
              disabled={hubRefreshing}
              aria-label="Refresh telemetry"
              title="Refresh telemetry"
            >
              <RefreshIcon
                size={14}
                className={hubRefreshing ? "spin" : undefined}
              />
            </button>
          </div>
        </div>
      </header>

      <main className="shell-main">
        {page === "hub" ? (
          <HubView
            snapshot={hubSnapshot}
            loading={hubLoading}
            error={hubError}
            onRetry={handleManualRefresh}
          />
        ) : null}
        {page === "network" ? <NetworkView refreshSeq={refreshSeq} /> : null}
        {page === "ai-connect" ? (
          <AiConnectView refreshSeq={refreshSeq} />
        ) : null}
        {page === "logs" ? <LogsView refreshSeq={refreshSeq} /> : null}
      </main>
    </>
  );
}
