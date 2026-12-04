/**
 * 我在解决什么问题？
 * 在 48px 顶栏中以极简精密方式展示当前多租户工作空间上下文，支持一键切换工作空间、
 * 识别个人/团队归属与 RBAC 角色，并直达 Account & Workspace 设置抽屉，不破坏四页主导航。
 */

import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import type { AccountUserView, AuthSessionState } from "../types/auth.ts";
import { CheckIcon } from "./Icons.tsx";
import { MetaText } from "./Primitives.tsx";

export type AccountDrawerSection = "workspaces" | "members" | "tokens" | "resources";

export interface WorkspaceSwitcherProps {
  session: AuthSessionState;
  switching?: boolean;
  onSwitchWorkspace: (workspaceId: string) => void | Promise<void>;
  onOpenAccount: (section?: AccountDrawerSection, focusCreate?: boolean) => void;
}

function userInitials(user: AccountUserView | null): string {
  const s = (user?.display_name || user?.username || "CA").trim();
  const w = s.split(/[\s._-]+/).filter(Boolean);
  return (w.length >= 2 ? `${w[0]?.[0] ?? ""}${w[1]?.[0] ?? ""}` : s.slice(0, 2)).toUpperCase();
}

function WsSvg({ size = 13, cls, children }: { size?: number; cls: string; children: ComponentChildren }) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" strokeLinejoin="round" class={cls} aria-hidden="true">
      {children}
    </svg>
  );
}

export function WorkspaceSwitcher({
  session,
  switching = false,
  onSwitchWorkspace,
  onOpenAccount,
}: WorkspaceSwitcherProps) {
  const [open, setOpen] = useState(false);
  const [imgErr, setImgErr] = useState(false);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);

  const user = session.user;
  const activeWs = session.active_workspace ?? session.workspaces[0] ?? null;

  useEffect(() => setImgErr(false), [user?.avatar_url]);

  useEffect(() => {
    if (!open) return undefined;
    const onDown = (e: PointerEvent) => {
      if (rootRef.current && e.target instanceof Node && !rootRef.current.contains(e.target)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        setOpen(false);
        triggerRef.current?.focus({ preventScroll: true });
      }
    };
    document.addEventListener("pointerdown", onDown);
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onDown);
      window.removeEventListener("keydown", onKey);
    };
  }, [open]);

  if (!session.authenticated || !user) return null;

  const rawAvatar = user.avatar_url?.trim() ?? "";
  const avatarSrc =
    !imgErr && ((rawAvatar.startsWith("/") && !rawAvatar.startsWith("//")) || rawAvatar.startsWith("https://"))
      ? rawAvatar
      : null;

  return (
    <div ref={rootRef} class="ws-switcher" data-cardo-entity="workspace-switcher" data-cardo-workspace-id={activeWs?.id ?? ""}>
      <button
        ref={triggerRef}
        type="button"
        class="ws-trigger"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={`Workspace: ${activeWs?.name ?? "None"}`}
        title={activeWs ? `${activeWs.name} · ${activeWs.is_personal ? "Personal" : "Team"} · ${activeWs.role}` : "Select workspace"}
        disabled={switching}
        onClick={() => setOpen((p) => !p)}
      >
        <WsSvg cls="ws-kind-icon">
          {activeWs?.is_personal ?? true ? (
            <>
              <circle cx="8" cy="5.5" r="2.5" />
              <path d="M3.25 13.25c0.6 -2.2 2.4 -3.5 4.75 -3.5s4.15 1.3 4.75 3.5" />
            </>
          ) : (
            <>
              <rect x="2.5" y="2.5" width="4.5" height="4.5" rx="1" />
              <rect x="9" y="2.5" width="4.5" height="4.5" rx="1" />
              <rect x="2.5" y="9" width="4.5" height="4.5" rx="1" />
              <rect x="9" y="9" width="4.5" height="4.5" rx="1" />
            </>
          )}
        </WsSvg>
        <span class="ws-trigger-name">{activeWs?.name ?? "Workspace"}</span>
        <WsSvg size={12} cls="ws-trigger-chevron"><path d="M4.5 6.25L8 9.75l3.5 -3.5" /></WsSvg>
      </button>

      <button
        type="button"
        class="ws-avatar-btn"
        aria-label="Open account and workspace settings"
        title={`${user.display_name || user.username} (@${user.username})`}
        onClick={() => {
          setOpen(false);
          onOpenAccount("workspaces");
        }}
      >
        {avatarSrc ? (
          <img src={avatarSrc} alt="" class="ws-avatar-img" referrerPolicy="no-referrer" loading="lazy" decoding="async" onError={() => setImgErr(true)} />
        ) : (
          <span class="ws-avatar-initials" aria-hidden="true">{userInitials(user)}</span>
        )}
      </button>

      {open ? (
        <div class="ws-popover" role="menu" aria-label="Switch workspace">
          <div class="ws-popover-head">
            <div class="cell-stack">
              <span class="cell-primary nowrap">{user.display_name || user.username}</span>
              <span class="cell-sub mono nowrap">@{user.username}</span>
            </div>
          </div>

          <div class="ws-popover-list">
            {session.workspaces.map((ws) => {
              const active = ws.id === activeWs?.id;
              return (
                <button
                  key={ws.id}
                  type="button"
                  role="menuitemradio"
                  aria-checked={active}
                  disabled={switching}
                  class={`ws-option${active ? " ws-option-active" : ""}`}
                  data-cardo-entity="workspace"
                  data-cardo-id={ws.id}
                  onClick={() => {
                    setOpen(false);
                    if (!active) void onSwitchWorkspace(ws.id);
                  }}
                >
                  <div class="ws-option-main">
                    <span class="ws-option-name">{ws.name}</span>
                    <MetaText tone="muted" mono>
                      {ws.is_personal ? "personal" : "team"} · {ws.role}
                      {ws.is_personal ? "" : ` · ${ws.member_count}`}
                    </MetaText>
                  </div>
                  {active ? <CheckIcon size={13} class="ws-option-check" /> : null}
                </button>
              );
            })}
          </div>

          <div class="ws-popover-foot">
            <button type="button" role="menuitem" class="ws-action-btn" onClick={() => { setOpen(false); onOpenAccount("workspaces", true); }}>
              + New workspace
            </button>
            <button type="button" role="menuitem" class="ws-action-btn" onClick={() => { setOpen(false); onOpenAccount("workspaces", false); }}>
              Account &amp; settings
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
