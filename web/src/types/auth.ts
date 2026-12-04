/**
 * Cardo v0.3.0 Multi-Tenant Accounts, Workspaces, RBAC, API Tokens & SSO wire contract.
 * 100% aligned with `crates/cardo-core/src/{model,config/schema}.rs` (`snake_case` JSON).
 */

import type { ExposureKind } from "./cardo.ts";

// ---------------------------------------------------------------------------
// Core Account & Workspace Enums
// ---------------------------------------------------------------------------

export type WorkspaceRole = "owner" | "admin" | "member" | "viewer";

export type RegistrationMode = "open" | "invite_only" | "disabled";

export type ExternalOAuthKind = "google" | "github" | "oidc";

export type WorkspaceAuthScheme =
  | "none"
  | "static_bearer"
  | "admin_bearer"
  | "admin_session"
  | "amp_jwt"
  | "oauth21"
  | "oauth21_or_bearer";

export type WorkspaceUpstreamAuthMode =
  | "none"
  | "bearer_inject"
  | "header_inject"
  | "passthrough";

// ---------------------------------------------------------------------------
// Account, Session, Workspace, RBAC, Invite & Token DTOs
// ---------------------------------------------------------------------------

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

export interface WorkspaceView {
  id: string;
  slug: string;
  name: string;
  is_personal: boolean;
  role: WorkspaceRole;
  member_count: number;
  created_at: string;
}

export interface WorkspaceMemberView {
  user_id: string;
  username: string;
  display_name: string;
  email: string | null;
  role: WorkspaceRole;
  joined_at: string;
}

export interface WorkspaceInviteView {
  id: string;
  workspace_id: string;
  role: WorkspaceRole;
  code_preview: string;
  expires_at: string;
  created_by: string;
  max_uses: number;
  uses: number;
  created_at: string;
}

export interface WorkspaceInviteCreated {
  invite: WorkspaceInviteView;
  code: string;
}

export interface ApiTokenView {
  id: string;
  workspace_id: string;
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
  active_workspace_id: string;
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
  active_workspace: WorkspaceView | null;
  workspaces: WorkspaceView[];
  oauth_providers: PublicOAuthProviderView[];
}

// ---------------------------------------------------------------------------
// Per-Workspace Isolated Resource Document (Matches `cardo-core` Config DTOs)
// ---------------------------------------------------------------------------

export interface WorkspacePortalServiceConfig {
  id: string;
  name: string;
  local_url?: string | null;
  tailnet_url?: string | null;
  public_url?: string | null;
  health_url?: string | null;
  endpoint_id?: string | null;
  labels?: Record<string, string>;
}

export interface WorkspacePortalGroupConfig {
  id: string;
  title: string;
  services: WorkspacePortalServiceConfig[];
}

export interface WorkspaceAiUpstreamConfig {
  id: string;
  kind?: string;
  url: string;
  auth_mode?: WorkspaceUpstreamAuthMode;
  auth_header?: string | null;
  auth_secret_ref?: string | null;
  disable_keepalive?: boolean;
  timeout_secs?: number;
}

export interface WorkspaceMcpProfileConfig {
  id: string;
  path: string;
  upstream_id: string;
  auth_scheme?: WorkspaceAuthScheme;
  read_only?: boolean;
  allow_tools?: string[];
  deny_tools?: string[];
  write_tool_prefixes?: string[];
  strip_headers?: string[];
  inject_headers?: Record<string, string>;
  max_response_bytes?: number | null;
  rate_limit_rpm?: number | null;
  resource_name?: string | null;
  scopes?: string[];
}

export interface WorkspaceModelContractConfig {
  alias: string;
  upstream_id: string;
  upstream_model: string;
  context_window: number;
  max_output_tokens?: number | null;
  allowed_efforts?: string[];
  denied_efforts?: string[];
  rpm_limit?: number | null;
  daily_budget_usd?: number | null;
  enabled?: boolean;
  phase_note?: string;
}

export interface WorkspaceNodeConfig {
  id: string;
  display_name: string;
  role?: string;
  tailscale_ip?: string | null;
  address?: string | null;
  expected_services?: string[];
}

export interface WorkspaceIngressRouteConfig {
  id: string;
  host: string;
  path_prefix?: string;
  exposure?: ExposureKind;
  auth_mode?: WorkspaceAuthScheme;
  target_url: string;
  endpoint_id?: string | null;
  track?: string;
}

export interface WorkspaceResourcesDoc {
  portal_groups: WorkspacePortalGroupConfig[];
  ai_upstreams: WorkspaceAiUpstreamConfig[];
  mcp_profiles: WorkspaceMcpProfileConfig[];
  model_contracts: WorkspaceModelContractConfig[];
  nodes: WorkspaceNodeConfig[];
  ingress_routes: WorkspaceIngressRouteConfig[];
}

// ---------------------------------------------------------------------------
// API Request & Ack Payloads
// ---------------------------------------------------------------------------

export interface RegisterRequest {
  username: string;
  password: string;
  display_name?: string;
  email?: string;
  invite_code?: string;
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface CreateWorkspaceRequest {
  name: string;
  slug?: string;
}

export interface CreateWorkspaceInviteRequest {
  role: WorkspaceRole;
  max_uses?: number;
  expires_in_hours?: number;
}

export interface CreateApiTokenRequest {
  name: string;
  scopes: string[];
  allowed_routes?: string[];
  expires_in_days?: number | null;
}

export interface AuthMutationAck {
  id?: string;
  deleted?: boolean;
  revoked?: boolean;
  removed?: boolean;
}

// ---------------------------------------------------------------------------
// Pure RBAC & Presentation Helpers
// ---------------------------------------------------------------------------

export const WORKSPACE_ROLE_RANK: Readonly<Record<WorkspaceRole, number>> = {
  owner: 3,
  admin: 2,
  member: 1,
  viewer: 0,
};

export function canManageWorkspace(role: WorkspaceRole): boolean {
  return role === "owner" || role === "admin";
}

export function canEditResources(role: WorkspaceRole): boolean {
  return role === "owner" || role === "admin" || role === "member";
}

export function canManageTokens(role: WorkspaceRole): boolean {
  return role === "owner" || role === "admin" || role === "member";
}

const ROLE_LABELS: Readonly<Record<WorkspaceRole, string>> = {
  owner: "Owner",
  admin: "Admin",
  member: "Member",
  viewer: "Viewer",
};

export function workspaceRoleLabel(role: WorkspaceRole): string {
  return ROLE_LABELS[role];
}

export function emptyWorkspaceResourcesDoc(): WorkspaceResourcesDoc {
  return {
    portal_groups: [],
    ai_upstreams: [],
    mcp_profiles: [],
    model_contracts: [],
    nodes: [],
    ingress_routes: [],
  };
}
