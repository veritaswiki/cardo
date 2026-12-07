/**
 * Scoped operator API tokens minting and revocation tab for AccountDrawer.
 */

import { deleteOperatorToken, postCreateOperatorToken } from "../api/auth.ts";
import { formatRelativeTime } from "../lib/format.ts";
import type { ApiTokenCreated, ApiTokenView } from "../types/auth.ts";
import { EXPIRIES, Field, Row, SCOPES, SecretCallout, onVal } from "./AccountDrawerPrimitives.tsx";
import { EmptyState, MetaText, SectionHeader } from "./Primitives.tsx";

function formatExpiry(iso: string): string {
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  const diff = ms - Date.now();
  if (diff <= 0) return "expired";
  const hrs = Math.round(diff / 3_600_000);
  if (hrs < 48) return `in ${Math.max(1, hrs)}h`;
  return `in ${Math.round(diff / 86_400_000)}d`;
}

export interface AccountTokensTabProps {
  loading: boolean;
  busy: boolean;
  newTok: ApiTokenCreated | null;
  setNewTok: (v: ApiTokenCreated | null) => void;
  copiedKey: string | null;
  copy: (text: string, key?: string) => Promise<boolean> | Promise<void> | void;
  tokName: string;
  setTokName: (v: string) => void;
  tokExp: string;
  setTokExp: (v: string) => void;
  tokScopes: string[];
  setTokScopes: (updater: (prev: string[]) => string[]) => void;
  tokRoutes: string;
  setTokRoutes: (v: string) => void;
  tokens: ApiTokenView[];
  setTokens: (updater: (prev: ApiTokenView[]) => ApiTokenView[]) => void;
  run: (fn: () => Promise<void>, fallback: string) => Promise<void>;
  confirmId: string | null;
  setConfirmId: (v: string | null) => void;
  setError: (msg: string | null) => void;
  setNotice: (msg: string | null) => void;
}

export function AccountTokensTab({
  loading,
  busy,
  newTok,
  setNewTok,
  copiedKey,
  copy,
  tokName,
  setTokName,
  tokExp,
  setTokExp,
  tokScopes,
  setTokScopes,
  tokRoutes,
  setTokRoutes,
  tokens,
  setTokens,
  run,
  confirmId,
  setConfirmId,
  setError,
  setNotice,
}: AccountTokensTabProps) {
  return (
    <>
      {newTok ? (
        <SecretCallout
          title={`Copy your new API token (${newTok.token.name})`}
          note="Shown once. Store it in a 0600 secret file or password manager."
          value={newTok.secret}
          copied={copiedKey === "tok"}
          label="Copy token"
          onCopy={() => void copy(newTok.secret, "tok")}
          onDismiss={() => setNewTok(null)}
        />
      ) : null}

      <section class="section-block">
        <SectionHeader title="Mint scoped operator token" />
        <form
          class="account-panel"
          onSubmit={(e) => {
            e.preventDefault();
            const name = tokName.trim();
            if (!name) return setError("Token name is required.");
            if (tokScopes.length === 0) return setError("Select at least one scope.");
            const routes = tokRoutes.split(",").map((r) => r.trim()).filter(Boolean);
            const exp = tokExp === "" ? null : Number.parseInt(tokExp, 10);
            void run(async () => {
              const r = await postCreateOperatorToken({
                name,
                scopes: tokScopes,
                allowed_routes: routes.length > 0 ? routes : undefined,
                expires_in_days: exp !== null && Number.isFinite(exp) ? exp : null,
              });
              setNewTok(r.data);
              setTokens((p) => [r.data.token, ...p]);
              setTokName("");
              setTokRoutes("");
            }, "Failed to mint API token.");
          }}
        >
          <div class="account-form-grid">
            <Field id="cardo-tok-name" label="Token name">
              <input id="cardo-tok-name" type="text" class="control-input" placeholder="MCP client or CI runner" value={tokName} onInput={onVal(setTokName)} required />
            </Field>
            <Field id="cardo-tok-exp" label="Expiration">
              <select id="cardo-tok-exp" class="control-select" value={tokExp} onChange={onVal(setTokExp)}>
                {EXPIRIES.map(([v, l]) => <option key={v || "none"} value={v}>{l}</option>)}
              </select>
            </Field>
          </div>
          <Field label="Scopes">
            <div class="scope-grid">
              {SCOPES.map((s) => (
                <label key={s} class="scope-check">
                  <input
                    type="checkbox"
                    checked={tokScopes.includes(s)}
                    onChange={() =>
                      setTokScopes((p) => (p.includes(s) ? p.filter((x) => x !== s) : [...p, s]))
                    }
                  />
                  <span class="mono">{s}</span>
                </label>
              ))}
            </div>
          </Field>
          <Field id="cardo-tok-routes" label="Allowed routes (optional, comma-separated)">
            <input id="cardo-tok-routes" type="text" class="control-input mono" placeholder="/mcp/memory/ro, /v1/models" value={tokRoutes} onInput={onVal(setTokRoutes)} />
          </Field>
          <div class="account-form-actions">
            <button type="submit" class="btn btn-primary btn-sm" disabled={busy}>
              {busy ? "Minting..." : "Create API token"}
            </button>
          </div>
        </form>
      </section>

      <section class="section-block">
        <SectionHeader title="Active API tokens" count={tokens.length} />
        {loading && tokens.length === 0 ? (
          <MetaText tone="muted">Loading API tokens...</MetaText>
        ) : tokens.length === 0 ? (
          <EmptyState text="No active API tokens. Mint a scoped operator token for MCP or /v1 model endpoints." />
        ) : (
          <div class="account-list">
            {tokens.map((t) => {
              const cid = `tok:${t.id}`;
              return (
                <Row
                  key={t.id}
                  entity="api-token"
                  id={t.id}
                  actions={
                    confirmId === cid ? (
                      <>
                        <button
                          type="button"
                          class="btn btn-danger btn-sm"
                          disabled={busy}
                          onClick={() =>
                            void run(async () => {
                              await deleteOperatorToken(t.id);
                              setTokens((p) => p.filter((x) => x.id !== t.id));
                              setConfirmId(null);
                              setNotice(`Revoked token "${t.name}".`);
                            }, "Failed to revoke token.")
                          }
                        >
                          Confirm revoke
                        </button>
                        <button type="button" class="btn btn-ghost btn-sm" onClick={() => setConfirmId(null)}>
                          Cancel
                        </button>
                      </>
                    ) : (
                      <button type="button" class="btn btn-ghost btn-sm" onClick={() => setConfirmId(cid)}>
                        Revoke
                      </button>
                    )
                  }
                >
                  <span class="cell-primary">{t.name}</span>
                  <span class="cell-sub mono">
                    {t.prefix} · {t.scopes.join(", ")}
                    {t.allowed_routes.length > 0 ? ` · routes: ${t.allowed_routes.join(", ")}` : ""}
                    {t.last_used_at ? ` · last used ${formatRelativeTime(t.last_used_at)}` : " · never used"}
                    {t.expires_at ? ` · expires ${formatExpiry(t.expires_at)}` : " · no expiry"}
                  </span>
                </Row>
              );
            })}
          </div>
        )}
      </section>
    </>
  );
}
