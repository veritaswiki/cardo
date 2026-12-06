/**
 * Scoped API tokens minting and revocation tab extracted from AccountDrawer.
 */

import { deleteWorkspaceToken, postCreateWorkspaceToken } from "../api/auth.ts";
import { formatRelativeTime } from "../lib/format.ts";
import type { ApiTokenCreated, ApiTokenView } from "../types/auth.ts";
import { EXPIRIES, Field, Row, SCOPES, SecretCallout, onVal } from "./AccountDrawerPrimitives.tsx";
import { EmptyState, MetaText, SectionHeader } from "./Primitives.tsx";

export interface AccountTokensTabProps {
  wsId: string | null;
  canMint: boolean;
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
  wsId,
  canMint,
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

          {canMint ? (
            <section class="section-block">
              <SectionHeader title="Mint scoped API token" />
              <form
                class="account-panel"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (!wsId) return;
                  const name = tokName.trim();
                  if (!name) return setError("Token name is required.");
                  if (tokScopes.length === 0) return setError("Select at least one scope.");
                  const routes = tokRoutes.split(",").map((r) => r.trim()).filter(Boolean);
                  const exp = tokExp === "" ? null : Number.parseInt(tokExp, 10);
                  void run(async () => {
                    const r = await postCreateWorkspaceToken(wsId, {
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
                      {EXPIRIES.map(([val, lbl]) => <option key={lbl} value={val}>{lbl}</option>)}
                    </select>
                  </Field>
                </div>
                <Field label="Scopes">
                  <div class="scope-grid" role="group" aria-label="Token scopes">
                    {SCOPES.map((sc) => {
                      const on = tokScopes.includes(sc);
                      return (
                        <button
                          key={sc}
                          type="button"
                          aria-pressed={on}
                          class={`client-tab mono${on ? " client-tab-active" : ""}`}
                          onClick={() => setTokScopes((p) => (p.includes(sc) ? p.filter((x) => x !== sc) : [...p, sc]))}
                        >
                          {sc}
                        </button>
                      );
                    })}
                  </div>
                </Field>
                <Field id="cardo-tok-routes" label="Allowed route prefixes (optional)">
                  <input id="cardo-tok-routes" type="text" class="control-input mono" placeholder="/mcp/nmem-readonly, /v1/" value={tokRoutes} onInput={onVal(setTokRoutes)} spellcheck={false} />
                </Field>
                <div class="section-actions">
                  <button type="submit" class="btn btn-primary btn-sm" disabled={busy}>{busy ? "Minting..." : "Mint API token"}</button>
                </div>
              </form>
            </section>
          ) : (
            <MetaText tone="muted">Viewer role cannot mint or revoke workspace API tokens.</MetaText>
          )}

          <section class="section-block">
            <SectionHeader title="Active API tokens" count={loading ? "..." : tokens.length} />
            {tokens.length === 0 && !loading ? (
              <EmptyState text="No API tokens minted for this workspace yet." />
            ) : (
              <div class="account-list">
                {tokens.map((tok) => (
                  <Row
                    key={tok.id}
                    entity="api-token"
                    id={tok.id}
                    actions={
                      canMint ? (
                        confirmId === `t:${tok.id}` ? (
                          <>
                            <button
                              type="button"
                              class="btn btn-sm btn-danger"
                              disabled={busy}
                              onClick={() => wsId && void run(async () => {
                                await deleteWorkspaceToken(wsId, tok.id);
                                setTokens((p) => p.filter((x) => x.id !== tok.id));
                                setConfirmId(null);
                                setNotice("API token revoked.");
                              }, "Failed to revoke token.")}
                            >
                              Confirm
                            </button>
                            <button type="button" class="btn btn-sm btn-ghost" disabled={busy} onClick={() => setConfirmId(null)}>Cancel</button>
                          </>
                        ) : (
                          <button type="button" class="btn btn-sm btn-danger" disabled={busy} onClick={() => setConfirmId(`t:${tok.id}`)}>Revoke</button>
                        )
                      ) : null
                    }
                  >
                    <span class="cell-inline">
                      <span class="cell-primary nowrap">{tok.name}</span>
                      <MetaText tone="accent" mono>
                        {tok.prefix.endsWith("...") ? tok.prefix : `${tok.prefix}...`}
                      </MetaText>
                    </span>
                    <MetaText tone="muted" mono>
                      {tok.scopes.join(" · ") || "no scopes"}{tok.allowed_routes.length > 0 ? ` · ${tok.allowed_routes.join(", ")}` : ""}
                    </MetaText>
                    <MetaText tone="muted" mono>
                      {tok.last_used_at ? `used ${formatRelativeTime(tok.last_used_at)}` : "never used"} · {formatRelativeTime(tok.created_at)}
                    </MetaText>
                  </Row>
                ))}
              </div>
            )}
          </section>
        </>
  );
}
