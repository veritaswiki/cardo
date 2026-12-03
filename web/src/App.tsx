import { useCallback, useEffect, useState } from "react";
import { fetchHub } from "./api/client.ts";
import {
  CardoMark,
  MoonIcon,
  RefreshIcon,
  SunIcon,
} from "./components/Icons.tsx";
import { StatusDot } from "./components/Primitives.tsx";
import { severityTone } from "./lib/format.ts";
import type { HubSnapshot } from "./types/cardo.ts";
import { AiConnectView } from "./views/AiConnectView.tsx";
import { HubView } from "./views/HubView.tsx";
import { LogsView } from "./views/LogsView.tsx";
import { NetworkView } from "./views/NetworkView.tsx";

type PageId = "hub" | "network" | "ai-connect" | "logs";
type ThemeMode = "dark" | "light";

const PAGES: ReadonlyArray<{ id: PageId; label: string }> = [
  { id: "hub", label: "Hub" },
  { id: "network", label: "Network" },
  { id: "ai-connect", label: "AI Connect" },
  { id: "logs", label: "Logs" },
];

const THEME_STORAGE_KEY = "cardo-theme";

function readInitialPage(): PageId {
  const hash = window.location.hash.replace(/^#\/?/, "");
  if (
    hash === "hub" ||
    hash === "network" ||
    hash === "ai-connect" ||
    hash === "logs"
  ) {
    return hash;
  }
  return "hub";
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
  const [page, setPage] = useState<PageId>(readInitialPage);
  const [theme, setTheme] = useState<ThemeMode>(readInitialTheme);
  const [refreshSeq, setRefreshSeq] = useState<number>(0);

  const [hubSnapshot, setHubSnapshot] = useState<HubSnapshot | null>(null);
  const [hubLoading, setHubLoading] = useState<boolean>(true);
  const [hubError, setHubError] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore restricted storage contexts.
    }
  }, [theme]);

  useEffect(() => {
    const onHashChange = () => setPage(readInitialPage());
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const loadHub = useCallback(async (signal?: AbortSignal) => {
    setHubLoading(true);
    try {
      const res = await fetchHub(signal);
      setHubSnapshot(res.data);
      setHubError(null);
    } catch (err) {
      if (signal?.aborted) return;
      setHubError(
        err instanceof Error ? err.message : "Failed to load Cardo hub status",
      );
    } finally {
      if (!signal?.aborted) setHubLoading(false);
    }
  }, []);

  useEffect(() => {
    const ctrl = new AbortController();
    void loadHub(ctrl.signal);
    return () => ctrl.abort();
  }, [loadHub, refreshSeq]);

  useEffect(() => {
    const interval = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void loadHub();
      }
    }, 15000);
    return () => window.clearInterval(interval);
  }, [loadHub]);

  function selectPage(next: PageId) {
    setPage(next);
    if (window.location.hash !== `#${next}`) {
      window.history.replaceState(null, "", `#${next}`);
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
              disabled={hubLoading}
              aria-label="Refresh telemetry"
              title="Refresh telemetry"
            >
              <RefreshIcon
                size={14}
                className={hubLoading ? "spin" : undefined}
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
