/**
 * Cardo Single-Operator Accounts, Sessions, Scoped API Tokens & External SSO wire contract.
 * Kept 1:1 locked with `crates/cardo-core/src/model/tenant.rs` via `contracts/wire-fixtures.json`.
 */

export type RegistrationMode = "open" | "invite_only" | "disabled";

export type ExternalOAuthKind = "google" | "github" | "oidc";

export interface AccountUserView {
  id: string;
  username: string;
  email: string | null;
  display_name: string;
  avatar_url: string | null;
  is_superadmin: boolean;
  providers: string[];
  created_at: string;
}

export interface ApiTokenView {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  allowed_routes: string[];
  last_used_at: string | null;
  expires_at: string | null;
  created_at: string;
}

export interface ApiTokenCreated {
  token: ApiTokenView;
  secret: string;
}

export interface UserSessionView {
  id: string;
  user_agent: string | null;
  current: boolean;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
}

export interface PublicOAuthProviderView {
  id: string;
  kind: ExternalOAuthKind;
  display_name: string;
  start_url: string;
}

export interface AuthSessionState {
  authenticated: boolean;
  auth_required: boolean;
  setup_required: boolean;
  registration_mode: RegistrationMode;
  legacy_admin_mode: boolean;
  user: AccountUserView | null;
  oauth_providers: PublicOAuthProviderView[];
}

export interface RegisterRequest {
  username: string;
  password: string;
  email?: string;
  display_name?: string;
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface CreateApiTokenRequest {
  name: string;
  scopes: string[];
  allowed_routes?: string[];
  expires_in_days?: number | null;
}
