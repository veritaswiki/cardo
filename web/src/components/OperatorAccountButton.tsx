/**
 * Compact single-operator header button opening the Account & API Tokens drawer.
 */

import { useEffect, useState } from "preact/hooks";
import type { AccountUserView, AuthSessionState } from "../types/auth.ts";

export type AccountDrawerSection = "tokens" | "sessions";

export interface OperatorAccountButtonProps {
  session: AuthSessionState;
  onOpenAccount: (section?: AccountDrawerSection) => void;
}

function userInitials(user: AccountUserView | null): string {
  const s = (user?.display_name || user?.username || "OP").trim();
  const w = s.split(/[\s._-]+/).filter(Boolean);
  return (w.length >= 2 ? `${w[0]?.[0] ?? ""}${w[1]?.[0] ?? ""}` : s.slice(0, 2)).toUpperCase();
}

export function OperatorAccountButton({
  session,
  onOpenAccount,
}: OperatorAccountButtonProps) {
  const [imgErr, setImgErr] = useState(false);
  const user = session.user;

  useEffect(() => setImgErr(false), [user?.avatar_url]);

  if (!session.authenticated || !user) return null;

  const rawAvatar = user.avatar_url?.trim() ?? "";
  const avatarSrc =
    !imgErr && ((rawAvatar.startsWith("/") && !rawAvatar.startsWith("//")) || rawAvatar.startsWith("https://"))
      ? rawAvatar
      : null;

  return (
    <div class="ws-switcher" data-cardo-entity="operator-account">
      <button
        type="button"
        class="ws-avatar-btn"
        aria-label="Open operator account and API tokens"
        title={`${user.display_name || user.username} (@${user.username})`}
        onClick={() => onOpenAccount("tokens")}
      >
        {avatarSrc ? (
          <img
            src={avatarSrc}
            alt=""
            class="ws-avatar-img"
            referrerPolicy="no-referrer"
            onError={() => setImgErr(true)}
          />
        ) : (
          <span class="ws-avatar-initials" aria-hidden="true">
            {userInitials(user)}
          </span>
        )}
      </button>
    </div>
  );
}
