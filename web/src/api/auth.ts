import {
  CardoApiError,
  type FetchLike,
  type UnwrappedEnvelope,
  requestEnvelope,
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

export const fetchAuthSession = (
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<AuthSessionState>> =>
  requestEnvelope<AuthSessionState>("/api/auth/session", {
    method: "GET",
    signal,
    fetchFn,
  });

export const postRegister = (
  body: RegisterRequest,
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<AuthSessionState>> =>
  requestEnvelope<AuthSessionState>("/api/auth/register", {
    method: "POST",
    body,
    signal,
    fetchFn,
  });

export const postLogin = (
  body: LoginRequest,
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<AuthSessionState>> =>
  requestEnvelope<AuthSessionState>("/api/auth/login", {
    method: "POST",
    body,
    signal,
    fetchFn,
  });

export const postLogout = (
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<AuthSessionState>> =>
  requestEnvelope<AuthSessionState>("/api/auth/logout", {
    method: "POST",
    body: {},
    signal,
    fetchFn,
  });

export const fetchUserSessions = (
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<UserSessionView[]>> =>
  requestEnvelope<UserSessionView[]>("/api/auth/sessions", {
    method: "GET",
    signal,
    fetchFn,
  });

export const deleteUserSession = (
  sessionId: string,
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<{ revoked: boolean }>> =>
  requestEnvelope<{ revoked: boolean }>(
    `/api/auth/sessions/${encodeURIComponent(sessionId)}`,
    {
      method: "DELETE",
      signal,
      fetchFn,
    },
  );

export const fetchOperatorTokens = (
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<ApiTokenView[]>> =>
  requestEnvelope<ApiTokenView[]>("/api/tokens", {
    method: "GET",
    signal,
    fetchFn,
  });

export const postCreateOperatorToken = (
  body: CreateApiTokenRequest,
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<ApiTokenCreated>> =>
  requestEnvelope<ApiTokenCreated>("/api/tokens", {
    method: "POST",
    body,
    signal,
    fetchFn,
  });

export const deleteOperatorToken = (
  tokenId: string,
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<{ revoked: boolean }>> =>
  requestEnvelope<{ revoked: boolean }>(
    `/api/tokens/${encodeURIComponent(tokenId)}`,
    {
      method: "DELETE",
      signal,
      fetchFn,
    },
  );
