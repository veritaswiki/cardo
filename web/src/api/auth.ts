/**
 * Typed HTTP client for Cardo v0.3.0 Multi-Tenant Accounts, Workspaces, RBAC,
 * API Tokens, Active Sessions, and Per-Workspace Resource Documents.
 */

import {
  CardoApiError,
  type FetchLike,
  type UnwrappedEnvelope,
  unwrapEnvelope,
} from "./client.ts";
import {
  type ApiTokenCreated,
  type ApiTokenView,
  type AuthMutationAck,
  type AuthSessionState,
  type CreateApiTokenRequest,
  type CreateWorkspaceInviteRequest,
  type CreateWorkspaceRequest,
  type LoginRequest,
  type RegisterRequest,
  type UserSessionView,
  type WorkspaceInviteCreated,
  type WorkspaceInviteView,
  type WorkspaceMemberView,
  type WorkspaceResourcesDoc,
  type WorkspaceRole,
  type WorkspaceView,
  emptyWorkspaceResourcesDoc,
} from "../types/auth.ts";

type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

async function reqAuth<T>(
  path: string,
  method: HttpMethod = "GET",
  bodyVal?: unknown,
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<T>> {
  const fetchImpl: FetchLike =
    fetchFn ?? ((input, init) => globalThis.fetch(input, init));
  const headers: Record<string, string> = { Accept: "application/json" };
  let body: string | undefined;
  if (bodyVal !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(bodyVal);
  }
  const res = await fetchImpl(path, {
    method,
    headers,
    body,
    credentials: "same-origin",
    signal,
  });
  if (res.status === 204) {
    return { data: {} as T, ts: new Date().toISOString(), warnings: [] };
  }
  const text = await res.text();
  let parsed: unknown;
  try {
    parsed = text.length > 0 ? (JSON.parse(text) as unknown) : null;
  } catch {
    throw new CardoApiError(
      `Unexpected non-JSON response from ${path} (HTTP ${res.status})`,
      {
        code: `http_${res.status}`,
        errClass:
          res.status === 401 || res.status === 403 ? "auth_denied" : "internal",
        httpStatus: res.status,
      },
    );
  }
  return unwrapEnvelope<T>(parsed, res.status);
}

const enc = encodeURIComponent;
const wsPath = (id: string, sub: string) => `/api/workspaces/${enc(id)}/${sub}`;

export const fetchAuthSession = (s?: AbortSignal, f?: FetchLike) =>
  reqAuth<AuthSessionState>("/api/auth/session", "GET", undefined, s, f);

export const postRegister = (
  req: RegisterRequest,
  s?: AbortSignal,
  f?: FetchLike,
) => reqAuth<AuthSessionState>("/api/auth/register", "POST", req, s, f);

export const postLogin = (req: LoginRequest, s?: AbortSignal, f?: FetchLike) =>
  reqAuth<AuthSessionState>("/api/auth/login", "POST", req, s, f);

export const postLogout = (s?: AbortSignal, f?: FetchLike) =>
  reqAuth<AuthSessionState>("/api/auth/logout", "POST", {}, s, f);

export const fetchUserSessions = (s?: AbortSignal, f?: FetchLike) =>
  reqAuth<UserSessionView[]>("/api/auth/sessions", "GET", undefined, s, f);

export const deleteUserSession = (
  sessionId: string,
  s?: AbortSignal,
  f?: FetchLike,
) =>
  reqAuth<AuthMutationAck>(
    `/api/auth/sessions/${enc(sessionId)}`,
    "DELETE",
    undefined,
    s,
    f,
  );

export const fetchWorkspaces = (s?: AbortSignal, f?: FetchLike) =>
  reqAuth<WorkspaceView[]>("/api/workspaces", "GET", undefined, s, f);

export const postCreateWorkspace = (
  req: CreateWorkspaceRequest,
  s?: AbortSignal,
  f?: FetchLike,
) => reqAuth<WorkspaceView>("/api/workspaces", "POST", req, s, f);

export const postSwitchWorkspace = (
  workspaceId: string,
  s?: AbortSignal,
  f?: FetchLike,
) =>
  reqAuth<AuthSessionState>(
    "/api/workspaces/switch",
    "POST",
    { workspace_id: workspaceId },
    s,
    f,
  );

export const fetchWorkspaceMembers = (
  workspaceId: string,
  s?: AbortSignal,
  f?: FetchLike,
) =>
  reqAuth<WorkspaceMemberView[]>(wsPath(workspaceId, "members"), "GET", undefined, s, f);

export const patchWorkspaceMemberRole = (
  workspaceId: string,
  userId: string,
  role: WorkspaceRole,
  s?: AbortSignal,
  f?: FetchLike,
) =>
  reqAuth<WorkspaceMemberView>(
    wsPath(workspaceId, `members/${enc(userId)}`),
    "PATCH",
    { role },
    s,
    f,
  );

export const deleteWorkspaceMember = (
  workspaceId: string,
  userId: string,
  s?: AbortSignal,
  f?: FetchLike,
) =>
  reqAuth<AuthMutationAck>(
    wsPath(workspaceId, `members/${enc(userId)}`),
    "DELETE",
    undefined,
    s,
    f,
  );

export const fetchWorkspaceInvites = (
  workspaceId: string,
  s?: AbortSignal,
  f?: FetchLike,
) =>
  reqAuth<WorkspaceInviteView[]>(wsPath(workspaceId, "invites"), "GET", undefined, s, f);

export const postCreateWorkspaceInvite = (
  workspaceId: string,
  req: CreateWorkspaceInviteRequest,
  s?: AbortSignal,
  f?: FetchLike,
) =>
  reqAuth<WorkspaceInviteCreated>(wsPath(workspaceId, "invites"), "POST", req, s, f);

export const postJoinWorkspace = (
  code: string,
  s?: AbortSignal,
  f?: FetchLike,
) => reqAuth<WorkspaceView>("/api/workspaces/join", "POST", { code }, s, f);

export const fetchWorkspaceTokens = (
  workspaceId: string,
  s?: AbortSignal,
  f?: FetchLike,
) => reqAuth<ApiTokenView[]>(wsPath(workspaceId, "tokens"), "GET", undefined, s, f);

export const postCreateWorkspaceToken = (
  workspaceId: string,
  req: CreateApiTokenRequest,
  s?: AbortSignal,
  f?: FetchLike,
) => reqAuth<ApiTokenCreated>(wsPath(workspaceId, "tokens"), "POST", req, s, f);

export const deleteWorkspaceToken = (
  workspaceId: string,
  tokenId: string,
  s?: AbortSignal,
  f?: FetchLike,
) =>
  reqAuth<AuthMutationAck>(
    wsPath(workspaceId, `tokens/${enc(tokenId)}`),
    "DELETE",
    undefined,
    s,
    f,
  );

export const fetchWorkspaceResources = (
  workspaceId: string,
  s?: AbortSignal,
  f?: FetchLike,
) =>
  reqAuth<WorkspaceResourcesDoc>(
    wsPath(workspaceId, "resources"),
    "GET",
    undefined,
    s,
    f,
  );

export const putWorkspaceResources = (
  workspaceId: string,
  doc: WorkspaceResourcesDoc,
  s?: AbortSignal,
  f?: FetchLike,
) =>
  reqAuth<WorkspaceResourcesDoc>(wsPath(workspaceId, "resources"), "PUT", doc, s, f);

const RESOURCE_KEYS = [
  "portal_groups",
  "ai_upstreams",
  "mcp_profiles",
  "model_contracts",
  "nodes",
  "ingress_routes",
] as const;

export type ResourcesParseResult =
  | { ok: true; doc: WorkspaceResourcesDoc }
  | { ok: false; error: string };

export function parseWorkspaceResourcesJson(raw: string): ResourcesParseResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Invalid JSON syntax",
    };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { ok: false, error: "Root document must be a JSON object." };
  }
  const rec = parsed as Record<string, unknown>;
  const allowed = new Set<string>(RESOURCE_KEYS);
  for (const k of Object.keys(rec)) {
    if (!allowed.has(k)) return { ok: false, error: `Unknown top-level field "${k}".` };
  }
  const out = emptyWorkspaceResourcesDoc();
  for (const k of RESOURCE_KEYS) {
    const v = rec[k];
    if (v === undefined) continue;
    if (!Array.isArray(v)) return { ok: false, error: `Field "${k}" must be an array.` };
    (out as unknown as Record<string, unknown[]>)[k] = v;
  }
  return { ok: true, doc: out };
}
