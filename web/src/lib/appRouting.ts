/**
 * Route resolution, theme persistence, lazy component loading, and page prefetch helpers for App.tsx.
 */

import type { ComponentType } from "preact";
import { useEffect, useState } from "preact/hooks";
import {
  CACHE_KEYS,
  fetchAiConnect,
  fetchHub,
  fetchLogs,
  fetchNetwork,
} from "../api/client.ts";
import { prefetchResource } from "./useResource.ts";

export type PageId = "hub" | "network" | "ai-connect" | "logs";
export type ThemeMode = "dark" | "light";

export interface ResolvedRoute {
  page: PageId;
  canonicalPath: string;
  needsNormalization: boolean;
}

export const PAGES: ReadonlyArray<{ id: PageId; label: string; keyHint: string }> = [
  { id: "hub", label: "Hub", keyHint: "1" },
  { id: "network", label: "Network", keyHint: "2" },
  { id: "ai-connect", label: "AI Connect", keyHint: "3" },
  { id: "logs", label: "Logs", keyHint: "4" },
];

export const THEME_STORAGE_KEY = "cardo-theme";

export const loadAuthGate = () =>
  import("../components/AuthGate.tsx").then((m) => m.AuthGate);
export const loadAccountDrawer = () =>
  import("../components/AccountDrawer.tsx").then((m) => m.AccountDrawer);
export const loadAiConnectView = () =>
  import("../views/AiConnectView.tsx").then((m) => m.AiConnectView);

export function useLazyComponent<P>(
  shouldLoad: boolean,
  loader: () => Promise<ComponentType<P>>,
): ComponentType<P> | null {
  const [comp, setComp] = useState<ComponentType<P> | null>(null);
  useEffect(() => {
    if (!shouldLoad || comp) return undefined;
    let active = true;
    void loader().then((loaded) => {
      if (active) setComp(() => loaded);
    });
    return () => {
      active = false;
    };
  }, [shouldLoad, comp, loader]);
  return comp;
}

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

export function readInitialTheme(): ThemeMode {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // Ignore restricted storage contexts.
  }
  return "dark";
}

export function consumeAuthErrorParam(): string | null {
  try {
    const sp = new URLSearchParams(window.location.search);
    const err = sp.get("auth_error")?.trim() || null;
    if (err) {
      sp.delete("auth_error");
      const nextSearch = sp.toString();
      const nextUrl = `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ""}${window.location.hash}`;
      window.history.replaceState(null, "", nextUrl);
    }
    return err;
  } catch {
    return null;
  }
}

export function prefetchPageData(target: PageId): Promise<unknown> {
  if (target === "hub") {
    return prefetchResource(CACHE_KEYS.hub, (s) => fetchHub(s).then((r) => r.data));
  }
  if (target === "network") {
    return prefetchResource(CACHE_KEYS.network, (s) =>
      fetchNetwork(s).then((r) => r.data),
    );
  }
  if (target === "ai-connect") {
    void loadAiConnectView();
    return prefetchResource(CACHE_KEYS.aiConnect, (s) =>
      fetchAiConnect(s).then((r) => r.data),
    );
  }
  return prefetchResource(CACHE_KEYS.logsDefault, (s) =>
    fetchLogs({ only_errors: false, limit: 200 }, s).then((r) => r.data),
  );
}

