/**
 * 我在解决什么问题？
 * 为多租户部署提供唯一、克制、零噪音的全屏认证入口：支持首次 Owner 初始化、密码登录/注册（遵循
 * registration_mode 与邀请码策略）以及内联零外链的 Google / GitHub / OIDC 单点登录。
 */

import type { ComponentChildren, JSX } from "preact";
import { useEffect, useId, useState } from "preact/hooks";
import { postLogin, postRegister } from "../api/auth.ts";
import type {
  AuthSessionState,
  ExternalOAuthKind,
  PublicOAuthProviderView,
} from "../types/auth.ts";
import { CardoMark } from "./Icons.tsx";
import { InlineBanner, MetaText } from "./Primitives.tsx";

export interface AuthGateProps {
  session: AuthSessionState;
  initialError?: string | null;
  onAuthenticated: (nextSession: AuthSessionState) => void;
}

type AuthMode = "login" | "register";

const onVal =
  (set: (v: string) => void) =>
  (e: JSX.TargetedEvent<HTMLInputElement, Event>) =>
    set(e.currentTarget.value);

function OAuthIcon({ kind }: { kind: ExternalOAuthKind }) {
  if (kind === "google") {
    return (
      <svg width={15} height={15} viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
        <path d="M14.7 8.18c0 -0.5 -0.04 -0.98 -0.13 -1.45H8v2.75h3.76a3.22 3.22 0 0 1 -1.4 2.11v1.76h2.26c1.32 -1.22 2.08 -3.01 2.08 -5.17ZM8 15c1.89 0 3.47 -0.63 4.62 -1.69l-2.26 -1.76c-0.63 0.42 -1.43 0.67 -2.36 0.67 -1.82 0 -3.36 -1.23 -3.91 -2.88H1.76v1.81A7 7 0 0 0 8 15ZM4.09 9.34A4.2 4.2 0 0 1 3.87 8c0 -0.47 0.08 -0.92 0.22 -1.34V4.85H1.76a7 7 0 0 0 0 6.3l2.33 -1.81ZM8 3.78c1.03 0 1.95 0.35 2.67 1.05l2 -2A6.72 6.72 0 0 0 8 1a7 7 0 0 0 -6.24 3.85l2.33 1.81C4.64 5.01 6.18 3.78 8 3.78Z" />
      </svg>
    );
  }
  if (kind === "github") {
    return (
      <svg width={15} height={15} viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
        <path d="M8 1a7 7 0 0 0 -2.21 13.64c0.35 0.06 0.48 -0.15 0.48 -0.34v-1.2c-1.95 0.42 -2.36 -0.94 -2.36 -0.94 -0.32 -0.81 -0.78 -1.02 -0.78 -1.02 -0.64 -0.44 0.05 -0.43 0.05 -0.43 0.7 0.05 1.08 0.72 1.08 0.72 0.62 1.07 1.64 0.76 2.04 0.58 0.06 -0.45 0.24 -0.76 0.44 -0.94 -1.56 -0.18 -3.2 -0.78 -3.2 -3.47 0 -0.77 0.27 -1.4 0.72 -1.89 -0.07 -0.18 -0.31 -0.9 0.07 -1.87 0 0 0.59 -0.19 1.93 0.72a6.7 6.7 0 0 1 3.52 0c1.34 -0.91 1.93 -0.72 1.93 -0.72 0.38 0.97 0.14 1.69 0.07 1.87 0.45 0.49 0.72 1.12 0.72 1.89 0 2.7 -1.64 3.29 -3.21 3.47 0.25 0.22 0.48 0.65 0.48 1.3v1.93c0 0.19 0.13 0.4 0.48 0.34A7 7 0 0 0 8 1Z" />
      </svg>
    );
  }
  return (
    <svg width={15} height={15} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="5.75" cy="8" r="2.75" />
      <path d="M8.5 8H14M11.75 8v2.25M13.5 8v1.5" />
    </svg>
  );
}

function Field({ id, label, children }: { id: string; label: string; children: ComponentChildren }) {
  return (
    <div class="auth-field">
      <label htmlFor={id} class="auth-label">{label}</label>
      {children}
    </div>
  );
}

function oauthLabel(p: PublicOAuthProviderView): string {
  const n = p.display_name.trim() || (p.kind === "google" ? "Google" : p.kind === "github" ? "GitHub" : "SSO");
  return /^continue with\b/i.test(n) ? n : `Continue with ${n}`;
}

export function AuthGate({ session, initialError = null, onAuthenticated }: AuthGateProps) {
  const canReg = session.setup_required || session.registration_mode !== "disabled";
  const [mode, setMode] = useState<AuthMode>(session.setup_required ? "register" : "login");
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [inviteCode, setInviteCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(initialError);
  const bid = useId();

  useEffect(() => {
    if (session.setup_required) setMode("register");
    else if (!canReg && mode === "register") setMode("login");
  }, [session.setup_required, canReg, mode]);

  useEffect(() => {
    if (initialError) setError(initialError);
  }, [initialError]);

  const eff: AuthMode = session.setup_required ? "register" : canReg ? mode : "login";
  const isReg = eff === "register";
  const invReq = !session.setup_required && session.registration_mode === "invite_only";
  const providers = session.oauth_providers.filter((p) => p.start_url.startsWith("/") && !p.start_url.startsWith("//"));

  async function onSubmit(e: JSX.TargetedEvent<HTMLFormElement, Event>) {
    e.preventDefault();
    const u = username.trim();
    if (!u) return setError("Enter a username or handle.");
    if (!password) return setError("Enter your password.");
    if (isReg && password.length < 8) return setError("Password must be at least 8 characters.");
    if (invReq && !inviteCode.trim()) return setError("An invite code is required to register.");
    setBusy(true);
    setError(null);
    try {
      const r = isReg
        ? await postRegister({
            username: u,
            password,
            display_name: displayName.trim() || undefined,
            email: email.trim() || undefined,
            invite_code: inviteCode.trim() || undefined,
          })
        : await postLogin({ username: u, password });
      onAuthenticated(r.data);
    } catch (err) {
      setError(err instanceof Error ? err.message : isReg ? "Account creation failed." : "Sign in failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class="auth-gate" data-cardo-entity="auth-gate" data-cardo-auth-mode={eff}>
      <section class="auth-card" aria-labelledby={`${bid}-h`}>
        <header class="auth-head">
          <span class="auth-mark" aria-hidden="true"><CardoMark size={20} /></span>
          <h1 id={`${bid}-h`} class="auth-title">
            {session.setup_required ? "Set up your Cardo workspace" : isReg ? "Create your account" : "Sign in to Cardo"}
          </h1>
          <p class="auth-subtitle">
            {session.setup_required
              ? "Create the first owner account to initialize your personal workspace."
              : isReg
                ? invReq
                  ? "Enter your invite code and credentials to join Cardo."
                  : "Create an account with an isolated personal workspace."
                : "Access your workspaces, services, and AI connect gateways."}
          </p>
        </header>

        {!session.setup_required && canReg ? (
          <div class="segment-group auth-mode-tabs" role="tablist" aria-label="Authentication mode">
            {(["login", "register"] as const).map((m) => (
              <button
                key={m}
                type="button"
                role="tab"
                aria-selected={eff === m}
                class={`segment-btn${eff === m ? " segment-btn-active" : ""}`}
                onClick={() => {
                  setMode(m);
                  setError(null);
                }}
              >
                {m === "login" ? "Sign in" : "Create account"}
              </button>
            ))}
          </div>
        ) : null}

        {error ? <InlineBanner tone="crit" role="alert" onDismiss={() => setError(null)}><span>{error}</span></InlineBanner> : null}

        {providers.length > 0 ? (
          <>
            <div class="auth-oauth-list">
              {providers.map((p) => (
                <a key={p.id} href={p.start_url} class="btn auth-oauth-btn" data-cardo-oauth-provider={p.id}>
                  <OAuthIcon kind={p.kind} />
                  <span>{oauthLabel(p)}</span>
                </a>
              ))}
            </div>
            <div class="auth-divider" aria-hidden="true"><span>or continue with password</span></div>
          </>
        ) : null}

        <form class="auth-form" onSubmit={(e) => void onSubmit(e)}>
          <Field id={`${bid}-u`} label={isReg ? "Username" : "Username or email"}>
            <input id={`${bid}-u`} type="text" class="control-input" placeholder="Username or handle" value={username} onInput={onVal(setUsername)} autoComplete="username" autoCapitalize="none" spellcheck={false} required autoFocus />
          </Field>

          {isReg ? (
            <>
              <Field id={`${bid}-dn`} label="Display name">
                <input id={`${bid}-dn`} type="text" class="control-input" placeholder="Display name (optional)" value={displayName} onInput={onVal(setDisplayName)} autoComplete="name" />
              </Field>
              <Field id={`${bid}-em`} label="Email">
                <input id={`${bid}-em`} type="email" class="control-input" placeholder="Work email (optional)" value={email} onInput={onVal(setEmail)} autoComplete="email" autoCapitalize="none" spellcheck={false} />
              </Field>
            </>
          ) : null}

          <Field id={`${bid}-pw`} label="Password">
            <input id={`${bid}-pw`} type="password" class="control-input" placeholder={isReg ? "At least 8 characters" : "Enter your password"} value={password} onInput={onVal(setPassword)} autoComplete={isReg ? "new-password" : "current-password"} minLength={isReg ? 8 : undefined} required />
          </Field>

          {isReg && !session.setup_required && session.registration_mode !== "disabled" ? (
            <Field id={`${bid}-inv`} label={invReq ? "Invite code" : "Invite code (optional)"}>
              <input id={`${bid}-inv`} type="text" class="control-input mono" placeholder={invReq ? "Required workspace invite code" : "Join an existing workspace"} value={inviteCode} onInput={onVal(setInviteCode)} autoComplete="off" spellcheck={false} required={invReq} />
            </Field>
          ) : null}

          <button type="submit" class="btn btn-primary auth-submit" disabled={busy}>
            {session.setup_required
              ? busy ? "Creating workspace..." : "Create owner account"
              : isReg ? (busy ? "Creating account..." : "Create account") : busy ? "Signing in..." : "Sign in"}
          </button>
        </form>

        <footer class="auth-foot">
          <MetaText tone="muted">
            {session.setup_required
              ? "First account becomes superadmin with a personal workspace."
              : session.registration_mode === "disabled"
                ? "Self-registration is disabled on this host."
                : "Sessions stay strictly same-origin and HttpOnly."}
          </MetaText>
        </footer>
      </section>
    </div>
  );
}
