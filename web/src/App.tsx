import { useCallback, useEffect, useMemo, useState } from "preact/hooks";
import {
  CACHE_KEYS,
  fetchAiConnect,
  fetchHub,
  fetchLogs,
  fetchNetwork,
} from "./api/client.ts";
import {
  CommandPalette,
  isEditableTarget,
  type PaletteItem,
} from "./components/CommandPalette.tsx";
import {
  CardoMark,
  MoonIcon,
  RefreshIcon,
  SearchIcon,
  SunIcon,
} from "./components/Icons.tsx";
import { Kbd, StatusDot } from "./components/Primitives.tsx";
import { accessBadgeLabel, healthTone, severityTone } from "./lib/format.ts";
import {
  getCachedResource,
  prefetchResource,
  useResource,
} from "./lib/useResource.ts";
import type {
  AiConnectSnapshot,
  HubSnapshot,
  NetworkSnapshot,
} from "./types/cardo.ts";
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

const PAGES: ReadonlyArray<{ id: PageId; label: string; keyHint: string }> = [
  { id: "hub", label: "Hub", keyHint: "1" },
  { id: "network", label: "Network", keyHint: "2" },
  { id: "ai-connect", label: "AI Connect", keyHint: "3" },
  { id: "logs", label: "Logs", keyHint: "4" },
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

  return { page: "hub", canonicalPath: "/", needsNormalization: false };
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

function prefetchPageData(target: PageId): Promise<unknown> {
  if (target === "hub") {
    return prefetchResource(CACHE_KEYS.hub, (s) => fetchHub(s).then((r) => r.data));
  }
  if (target === "network") {
    return prefetchResource(CACHE_KEYS.network, (s) =>
      fetchNetwork(s).then((r) => r.data),
    );
  }
  if (target === "ai-connect") {
    return prefetchResource(CACHE_KEYS.aiConnect, (s) =>
      fetchAiConnect(s).then((r) => r.data),
    );
  }
  return prefetchResource(CACHE_KEYS.logsDefault, (s) =>
    fetchLogs({ only_errors: false, limit: 200 }, s).then((r) => r.data),
  );
}

export function App() {
  const [page, setPage] = useState<PageId>(
    () =>
      resolvePageRoute(window.location.pathname, window.location.hash).page,
  );
  const [theme, setTheme] = useState<ThemeMode>(readInitialTheme);
  const [refreshSeq, setRefreshSeq] = useState<number>(0);
  const [paletteOpen, setPaletteOpen] = useState<boolean>(false);
  const [paletteVersion, setPaletteVersion] = useState<number>(0);
  const [focusNodeId, setFocusNodeId] = useState<string | null>(null);
  const [autoExportDiagnostics, setAutoExportDiagnostics] = useState<boolean>(false);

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

  const handleManualRefresh = useCallback(() => {
    setRefreshSeq((n) => n + 1);
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => (prev === "dark" ? "light" : "dark"));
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
        const searchEl = document.querySelector<HTMLInputElement>("[data-cardo-search]");
        if (searchEl) {
          searchEl.focus();
          searchEl.select();
        } else {
          setPaletteOpen(true);
        }
      } else if (k === "r") {
        e.preventDefault();
        handleManualRefresh();
      } else if (k === "t") {
        e.preventDefault();
        toggleTheme();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [paletteOpen, selectPage, handleManualRefresh, toggleTheme]);

  const paletteItems = useMemo<PaletteItem[]>(() => {
    void paletteVersion;
    const items: PaletteItem[] = PAGES.map((p) => ({
      id: `nav:${p.id}`,
      group: "Navigate",
      label: p.label,
      subtitle: pageToPath(p.id),
      shortcut: p.keyHint,
      keywords: `view page tab ${p.id}`,
      onSelect: () => selectPage(p.id),
    }));

    items.push(
      {
        id: "action:refresh",
        group: "Actions",
        label: "Refresh Telemetry",
        subtitle: "Reload active snapshot",
        shortcut: "r",
        keywords: "reload sync fetch",
        onSelect: handleManualRefresh,
      },
      {
        id: "action:theme",
        group: "Actions",
        label:
          theme === "dark"
            ? "Switch to Swiss Ceramic (Light)"
            : "Switch to Obsidian Precision (Dark)",
        subtitle: `Current: ${theme}`,
        shortcut: "t",
        keywords: "theme dark light appearance color",
        onSelect: toggleTheme,
      },
      {
        id: "action:diagnostics",
        group: "Actions",
        label: "Export Redacted Diagnostic Snapshot",
        subtitle: "GET /api/diagnostics → JSON pack",
        keywords: "export diagnostics bundle logs json agent",
        onSelect: () => {
          setAutoExportDiagnostics(true);
          selectPage("logs");
        },
      },
    );

    if (hubSnapshot) {
      for (const group of hubSnapshot.groups) {
        for (const svc of group.services) {
          const isOffline = svc.access_badge === "offline" || !svc.url;
          items.push({
            id: `svc:${svc.id}`,
            group: "Services",
            label: svc.name,
            subtitle: svc.url || "offline",
            keywords: `${group.title} ${svc.id} ${svc.access_badge}`,
            badge: accessBadgeLabel(svc.access_badge),
            badgeTone:
              svc.access_badge === "tailnet_direct"
                ? "ok"
                : svc.access_badge === "local_loopback"
                  ? "accent"
                  : svc.access_badge === "offline"
                    ? "crit"
                    : "muted",
            dotTone: healthTone(svc.health),
            external: !isOffline,
            disabled: isOffline,
            entity: "service",
            entityId: svc.id,
            onSelect: () => {
              if (!isOffline) window.open(svc.url, "_blank", "noopener,noreferrer");
            },
          });
        }
      }
    }

    const netSnap = getCachedResource<NetworkSnapshot>(CACHE_KEYS.network)?.data;
    if (netSnap) {
      for (const node of netSnap.nodes) {
        items.push({
          id: `node:${node.id}`,
          group: "Nodes",
          label: node.display_name,
          subtitle: node.tailscale_ip ?? node.id,
          keywords: `${node.role} ${node.source} ${node.tailscale_relay ?? "direct"}`,
          badge: node.role,
          dotTone:
            !node.reachable || node.error
              ? "crit"
              : node.tailscale_relay
                ? "warn"
                : "ok",
          entity: "node",
          entityId: node.id,
          onSelect: () => {
            setFocusNodeId(node.id);
            selectPage("network");
          },
        });
      }
    }

    const aiSnap = getCachedResource<AiConnectSnapshot>(CACHE_KEYS.aiConnect)?.data;
    if (aiSnap) {
      for (const prof of aiSnap.mcp_profiles) {
        items.push({
          id: `profile:${prof.id}`,
          group: "AI Connect",
          label: `MCP · ${prof.id}`,
          subtitle: prof.path,
          keywords: `mcp profile ${prof.upstream_id} ${prof.auth_scheme}`,
          badge: `${prof.exposed_tool_count} tools`,
          badgeTone: prof.read_only ? "ok" : "warn",
          dotTone: healthTone(prof.health),
          entity: "profile",
          entityId: prof.id,
          onSelect: () => selectPage("ai-connect"),
        });
      }
      for (const mc of aiSnap.model_contracts) {
        items.push({
          id: `model:${mc.alias}`,
          group: "AI Connect",
          label: `Model · ${mc.alias}`,
          subtitle: `${mc.upstream_id} → ${mc.upstream_model}`,
          keywords: `model alias contract ${mc.upstream_model}`,
          badge: mc.enabled ? "enabled" : "disabled",
          badgeTone: mc.enabled ? "ok" : "muted",
          dotTone: mc.enabled ? "ok" : "muted",
          entity: "model",
          entityId: mc.alias,
          onSelect: () => selectPage("ai-connect"),
        });
      }
    }

    return items;
  }, [
    hubSnapshot,
    theme,
    paletteVersion,
    selectPage,
    handleManualRefresh,
    toggleTheme,
  ]);

  const overall = hubSnapshot?.overall ?? "unknown";
  const activeStreams = hubSnapshot?.active_streams ?? 0;
  const alertCount = hubSnapshot?.alerts.length ?? 0;
  const versionText = hubSnapshot ? `v${hubSnapshot.version}` : "v0.1.0";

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
              onClick={handleManualRefresh}
              disabled={hubRefreshing}
              aria-label="Refresh telemetry"
              title="Refresh telemetry (r)"
            >
              <RefreshIcon size={14} class={hubRefreshing ? "spin" : undefined} />
            </button>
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
            onRetry={handleManualRefresh}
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
          <AiConnectView refreshSeq={refreshSeq} />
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
