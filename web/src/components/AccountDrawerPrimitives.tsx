/**
 * Shared form/row/secret-callout primitives for AccountDrawer.
 */

import type { ComponentChildren, JSX } from "preact";
import type { WorkspaceRole } from "../types/auth.ts";
import { CheckIcon, CopyIcon } from "./Icons.tsx";
import type { AccountDrawerSection } from "./WorkspaceSwitcher.tsx";

export const TABS: ReadonlyArray<[AccountDrawerSection, string]> = [
  ["workspaces", "Workspaces"],
  ["members", "Members"],
  ["tokens", "API Tokens"],
  ["resources", "Resources"],
];
export const ROLES: ReadonlyArray<Exclude<WorkspaceRole, "owner">> = ["admin", "member", "viewer"];
export const SCOPES = ["mcp:read", "mcp:write", "models:invoke", "logs:read", "control:plan", "control:apply"] as const;
export const EXPIRIES: ReadonlyArray<[string, string]> = [["", "No expiry"], ["7", "7 days"], ["30", "30 days"], ["90", "90 days"], ["365", "365 days"]];

export const onVal =
  (set: (v: string) => void) =>
  (e: JSX.TargetedEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement, Event>) =>
    set(e.currentTarget.value);

export const slugify = (raw: string, fallback: string) =>
  raw.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 48) || fallback;

export function Field({ id, label, children }: { id?: string; label: string; children: ComponentChildren }) {
  return (
    <div class="auth-field">
      {id ? <label htmlFor={id} class="auth-label">{label}</label> : <span class="auth-label">{label}</span>}
      {children}
    </div>
  );
}

export function Row({
  entity,
  id,
  actions,
  children,
}: {
  entity: string;
  id: string;
  actions?: ComponentChildren;
  children: ComponentChildren;
}) {
  return (
    <div class="account-row" data-cardo-entity={entity} data-cardo-id={id}>
      <div class="account-row-main">{children}</div>
      {actions ? <div class="account-row-actions">{actions}</div> : null}
    </div>
  );
}

export function SecretCallout({
  title,
  note,
  value,
  copied,
  label,
  onCopy,
  onDismiss,
}: {
  title: string;
  note?: string;
  value: string;
  copied: boolean;
  label: string;
  onCopy: () => void;
  onDismiss: () => void;
}) {
  return (
    <div class="secret-callout" role="status">
      <div class="pane-head">
        <span class="cell-primary">{title}</span>
        <button type="button" class="btn btn-ghost btn-sm" onClick={onDismiss}>Dismiss</button>
      </div>
      {note ? <span class="cell-sub">{note}</span> : null}
      <div class="secret-callout-row">
        <code class="secret-value mono">{value}</code>
        <button type="button" class="btn btn-sm" onClick={onCopy}>
          {copied ? <><CheckIcon size={13} />Copied</> : <><CopyIcon size={13} />{label}</>}
        </button>
      </div>
    </div>
  );
}

