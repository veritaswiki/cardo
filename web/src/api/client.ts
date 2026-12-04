import { invalidateResourceCache } from "../lib/useResource.ts";
import type {
  AiConnectSnapshot,
  ApiEnvelope,
  ApplyReceipt,
  DiagnosticBundle,
  ErrorClass,
  HealthzResponse,
  HubSnapshot,
  LogQueryParams,
  LogsResponse,
  ModuleStatusView,
  NetworkSnapshot,
  PlanReceipt,
  RollbackReceipt,
  UpdateStatusView,
} from "../types/cardo.ts";

export { invalidateResourceCache };

let activeWorkspaceId: string | null = null;

/**
 * Sets or clears the active workspace ID sent via `X-Cardo-Workspace`
 * on management API requests alongside same-origin session cookies.
 */
export function setActiveWorkspaceHeader(workspaceId: string | null): void {
  const clean = workspaceId?.trim() || null;
  activeWorkspaceId = clean;
}

export function getActiveWorkspaceHeader(): string | null {
  return activeWorkspaceId;
}

export interface UnwrappedEnvelope<T> {
  data: T;
  ts: string;
  warnings: string[];
}

export class CardoApiError<T = unknown> extends Error {
  readonly code: string;
  readonly errClass: ErrorClass;
  readonly httpStatus: number;
  readonly warnings: string[];
  readonly data: T | null;

  constructor(
    message: string,
    opts: {
      code?: string;
      errClass?: ErrorClass;
      httpStatus?: number;
      warnings?: string[];
      data?: T | null;
    } = {},
  ) {
    super(message);
    this.name = "CardoApiError";
    this.code = opts.code ?? "request_failed";
    this.errClass = opts.errClass ?? "internal";
    this.httpStatus = opts.httpStatus ?? 500;
    this.warnings = opts.warnings ?? [];
    this.data = opts.data ?? null;
  }
}

export type FetchLike = (
  input: string,
  init?: RequestInit,
) => Promise<Response>;

/**
 * Validates and unwraps a `cardo_core::model::ApiEnvelope<T>` JSON payload.
 */
export function unwrapEnvelope<T>(
  raw: unknown,
  httpStatus = 200,
): UnwrappedEnvelope<T> {
  if (typeof raw !== "object" || raw === null) {
    throw new CardoApiError("Malformed API response envelope", {
      code: "invalid_envelope",
      errClass: "internal",
      httpStatus,
    });
  }

  const candidate = raw as Partial<ApiEnvelope<T>>;
  if (typeof candidate.ok !== "boolean" || typeof candidate.ts !== "string") {
    throw new CardoApiError("API response missing required envelope fields", {
      code: "invalid_envelope",
      errClass: "internal",
      httpStatus,
    });
  }

  const warnings = Array.isArray(candidate.warnings)
    ? candidate.warnings.filter((w): w is string => typeof w === "string")
    : [];

  if (!candidate.ok) {
    const apiErr = candidate.error;
    throw new CardoApiError<T>(
      apiErr?.message ?? `Request failed (HTTP ${httpStatus})`,
      {
        code: apiErr?.code ?? `http_${httpStatus}`,
        errClass: apiErr?.err_class ?? "internal",
        httpStatus,
        warnings,
        data: candidate.data ?? null,
      },
    );
  }

  if (candidate.data === null || candidate.data === undefined) {
    throw new CardoApiError("API envelope succeeded with empty data payload", {
      code: "empty_data",
      errClass: "internal",
      httpStatus,
      warnings,
    });
  }

  return {
    data: candidate.data,
    ts: candidate.ts,
    warnings,
  };
}

/**
 * Encodes `LogQueryParams` into a canonical query string for `GET /api/logs`.
 */
export function buildLogQueryParams(params: LogQueryParams): string {
  const sp = new URLSearchParams();

  const source = params.source?.trim();
  if (source) sp.set("source", source);

  const nodeId = params.node_id?.trim();
  if (nodeId) sp.set("node_id", nodeId);

  const service = params.service?.trim();
  if (service) sp.set("service", service);

  if (params.kind) sp.set("kind", params.kind);

  if (params.only_errors === true) {
    sp.set("only_errors", "true");
  }

  const keyword = params.keyword?.trim();
  if (keyword) sp.set("keyword", keyword);

  const since = params.since?.trim();
  if (since) sp.set("since", since);

  if (
    typeof params.limit === "number" &&
    Number.isFinite(params.limit) &&
    params.limit > 0
  ) {
    sp.set("limit", String(Math.floor(params.limit)));
  }

  const encoded = sp.toString();
  return encoded.length > 0 ? `?${encoded}` : "";
}

/**
 * Formats a `DiagnosticBundle` as clean 2-space JSON ready to copy or download.
 */
export function formatDiagnosticSnapshot(bundle: DiagnosticBundle): string {
  return `${JSON.stringify(bundle, null, 2)}\n`;
}

/**
 * Generates a deterministic sanitized download filename for a diagnostic bundle.
 */
export function diagnosticSnapshotFilename(bundle: DiagnosticBundle): string {
  const stamp = bundle.generated_at
    .replaceAll("-", "")
    .replaceAll(":", "")
    .replace(/\.\d+/, "")
    .replace(/[^0-9A-Za-zT]/g, "");
  return `cardo-diagnostics-${stamp || "snapshot"}.json`;
}

async function requestEnvelope<T>(
  path: string,
  options: {
    method?: "GET" | "POST";
    body?: unknown;
    signal?: AbortSignal;
    fetchFn?: FetchLike;
  } = {},
): Promise<UnwrappedEnvelope<T>> {
  const fetchImpl: FetchLike =
    options.fetchFn ?? ((input, init) => globalThis.fetch(input, init));
  const method = options.method ?? "GET";
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (activeWorkspaceId && path.startsWith("/api/")) {
    headers["X-Cardo-Workspace"] = activeWorkspaceId;
  }
  let body: string | undefined;
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  }

  const res = await fetchImpl(path, {
    method,
    headers,
    body,
    credentials: "same-origin",
    signal: options.signal,
  });

  const text = await res.text();
  let parsed: unknown;
  try {
    parsed = text.length > 0 ? (JSON.parse(text) as unknown) : null;
  } catch {
    throw new CardoApiError(
      `Unexpected non-JSON response from ${path} (HTTP ${res.status})`,
      {
        code: `http_${res.status}`,
        errClass: res.status === 401 || res.status === 403 ? "auth_denied" : "internal",
        httpStatus: res.status,
      },
    );
  }

  return unwrapEnvelope<T>(parsed, res.status);
}

export const CACHE_KEYS = {
  hub: "cardo:hub",
  network: "cardo:network",
  aiConnect: "cardo:ai-connect",
  logsPrefix: "cardo:logs:",
  logsDefault: "cardo:logs:all|0|",
} as const;

export function fetchHealthz(
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<HealthzResponse>> {
  return requestEnvelope<HealthzResponse>("/healthz", { signal, fetchFn });
}

export function fetchHub(
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<HubSnapshot>> {
  return requestEnvelope<HubSnapshot>("/api/hub", { signal, fetchFn });
}

export function fetchNetwork(
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<NetworkSnapshot>> {
  return requestEnvelope<NetworkSnapshot>("/api/network", { signal, fetchFn });
}

export function fetchAiConnect(
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<AiConnectSnapshot>> {
  return requestEnvelope<AiConnectSnapshot>("/api/ai-connect", {
    signal,
    fetchFn,
  });
}

export function fetchLogs(
  params: LogQueryParams = {},
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<LogsResponse>> {
  return requestEnvelope<LogsResponse>(
    `/api/logs${buildLogQueryParams(params)}`,
    { signal, fetchFn },
  );
}

export function fetchDiagnostics(
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<DiagnosticBundle>> {
  return requestEnvelope<DiagnosticBundle>("/api/diagnostics", {
    signal,
    fetchFn,
  });
}

export function fetchModules(
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<ModuleStatusView[]>> {
  return requestEnvelope<ModuleStatusView[]>("/api/modules", {
    signal,
    fetchFn,
  });
}

export function fetchUpdateStatus(
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<UpdateStatusView>> {
  return requestEnvelope<UpdateStatusView>("/api/update/status", {
    signal,
    fetchFn,
  });
}

export function postControlPlan(
  yaml: string,
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<PlanReceipt>> {
  return requestEnvelope<PlanReceipt>("/api/control/plan", {
    method: "POST",
    body: { yaml },
    signal,
    fetchFn,
  });
}

export function postControlApply(
  planId: string,
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<ApplyReceipt>> {
  return requestEnvelope<ApplyReceipt>("/api/control/apply", {
    method: "POST",
    body: { plan_id: planId },
    signal,
    fetchFn,
  });
}

export function postControlRollback(
  signal?: AbortSignal,
  fetchFn?: FetchLike,
): Promise<UnwrappedEnvelope<RollbackReceipt>> {
  return requestEnvelope<RollbackReceipt>("/api/control/rollback", {
    method: "POST",
    body: {},
    signal,
    fetchFn,
  });
}
