/**
 * Command palette item builder extracted from App.tsx.
 */

import { CACHE_KEYS } from "../api/client.ts";
import type { PaletteItem } from "../components/CommandPalette.tsx";
import type { AccountDrawerSection } from "../components/WorkspaceSwitcher.tsx";
import type { AuthSessionState } from "../types/auth.ts";
import type {
  AiConnectSnapshot,
  HubSnapshot,
  NetworkSnapshot,
} from "../types/cardo.ts";
import { PAGES, pageToPath, type PageId, type ThemeMode } from "./appRouting.ts";
import { accessBadgeLabel, healthTone } from "./format.ts";
import { getCachedResource } from "./useResource.ts";

export interface BuildPaletteItemsArgs {
  hubSnapshot: HubSnapshot | null;
  theme: ThemeMode;
  paletteVersion: number;
  authState: AuthSessionState | null;
  selectPage: (next: PageId) => void;
  onManualRefresh: () => void;
  toggleTheme: () => void;
  onOpenAccount: (section?: AccountDrawerSection, focusCreate?: boolean) => void;
  onOpenSignIn: () => void;
  setAutoExportDiagnostics: (v: boolean) => void;
  setFocusNodeId: (id: string | null) => void;
}

export function buildPaletteItems({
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
}: BuildPaletteItemsArgs): PaletteItem[] {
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
        onSelect: onManualRefresh,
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

    if (authState?.authenticated && authState.user) {
      items.push({
        id: "action:account",
        group: "Actions",
        label: "Account & Workspace Settings",
        subtitle: authState.active_workspace?.name ?? authState.user.username,
        keywords: "account workspace members tokens resources sessions sign out",
        onSelect: () => onOpenAccount("workspaces", false),
      });
    } else if (authState && !authState.authenticated) {
      items.push({
        id: "action:signin",
        group: "Actions",
        label: authState.setup_required
          ? "Set up Cardo Owner Account"
          : "Sign in / Create Account",
        subtitle: "Multi-tenant workspaces & SSO",
        keywords: "login register account workspace sso oauth",
        onSelect: onOpenSignIn,
      });
    }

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
              if (!isOffline)
                window.open(svc.url, "_blank", "noopener,noreferrer");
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

    const aiSnap =
      getCachedResource<AiConnectSnapshot>(CACHE_KEYS.aiConnect)?.data;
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
}
