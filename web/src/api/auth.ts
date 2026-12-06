/**
 * Typed HTTP client for Cardo single-operator accounts, sessions, external SSO,
 * and scoped operator API tokens (`/api/tokens`).
 */

import {
  CardoApiError,
  type FetchLike,
  type UnwrappedEnvelope,
  unwrapEnvelope,
} from "./client.ts";
import type {
  ApiTokenCreated,
  ApiTokenView,
  AuthSessionState,
  CreateApiTokenRequest,
  LoginRequest,
  RegisterRequest,
  UserSessionView,
} from "../types/auth.ts";

export { CardoApiError };

type HttpMethod = "GET" | "POST" | "DELETE";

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
  const text = await res.text();
  let parsed: unknown;
  try {
    parsed = text ? JSON.parse(text) : null;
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

export const fetchAuthSession = (
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<AuthSessionState>> =>
  reqAuth<AuthSessionState>("/api/auth/session", "GET", undefined, signal, fetchFn);

export const postRegister = (
  body: RegisterRequest,
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<AuthSessionState>> =>
  reqAuth<AuthSessionState>("/api/auth/register", "POST", body, signal, fetchFn);

export const postLogin = (
  body: LoginRequest,
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<AuthSessionState>> =>
  reqAuth<AuthSessionState>("/api/auth/login", "POST", body, signal, fetchFn);

export const postLogout = (
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<AuthSessionState>> =>
  reqAuth<AuthSessionState>("/api/auth/logout", "POST", {}, signal, fetchFn);

export const fetchUserSessions = (
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<UserSessionView[]>> =>
  reqAuth<UserSessionView[]>("/api/auth/sessions", "GET", undefined, signal, fetchFn);

export const deleteUserSession = (
  sessionId: string,
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<{ revoked: boolean }>> =>
  reqAuth<{ revoked: boolean }>(
    `/api/auth/sessions/${encodeURIComponent(sessionId)}`,
    "DELETE",
    undefined,
    signal,
    fetchFn,
  );

export const fetchOperatorTokens = (
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<ApiTokenView[]>> =>
  reqAuth<ApiTokenView[]>("/api/tokens", "GET", undefined, signal, fetchFn);

export const postCreateOperatorToken = (
  body: CreateApiTokenRequest,
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<ApiTokenCreated>> =>
  reqAuth<ApiTokenCreated>("/api/tokens", "POST", body, signal, fetchFn);

export const deleteOperatorToken = (
  tokenId: string,
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<{ revoked: boolean }>> =>
  reqAuth<{ revoked: boolean }>(
    `/api/tokens/${encodeURIComponent(tokenId)}`,
    "DELETE",
    undefined,
    signal,
    fetchFn,
  );
