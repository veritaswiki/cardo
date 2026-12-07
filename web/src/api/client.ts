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

export const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;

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

export function formatDiagnosticSnapshot(bundle: DiagnosticBundle): string {
  return `${JSON.stringify(bundle, null, 2)}\n`;
}

export function diagnosticSnapshotFilename(bundle: DiagnosticBundle): string {
  const stamp = bundle.generated_at
    .replaceAll("-", "")
    .replaceAll(":", "")
    .replace(/\.\d+/, "")
    .replace(/[^0-9A-Za-zT]/g, "");
  return `cardo-diagnostics-${stamp || "snapshot"}.json`;
}

export async function requestEnvelope<T>(
  path: string,
  options: {
    method?: "GET" | "POST" | "DELETE";
    body?: unknown;
    signal?: AbortSignal;
    fetchFn?: FetchLike;
    timeoutMs?: number;
  } = {},
): Promise<UnwrappedEnvelope<T>> {
  const fetchImpl: FetchLike =
    options.fetchFn ?? ((input, init) => globalThis.fetch(input, init));
  const method = options.method ?? "GET";
  const timeoutMs =
    typeof options.timeoutMs === "number" &&
    Number.isFinite(options.timeoutMs) &&
    options.timeoutMs > 0
      ? options.timeoutMs
      : DEFAULT_REQUEST_TIMEOUT_MS;
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  let body: string | undefined;
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  }

  const ctrl = new AbortController();
  const callerSignal = options.signal;
  let timedOut = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let rejectTimeout: ((err: CardoApiError) => void) | undefined;

  const onCallerAbort = () => {
    ctrl.abort(callerSignal?.reason);
  };

  const timeoutPromise = new Promise<never>((_, reject) => {
    rejectTimeout = reject;
  });

  if (callerSignal?.aborted) {
    ctrl.abort(callerSignal.reason);
  } else {
    callerSignal?.addEventListener("abort", onCallerAbort, { once: true });
    timer = setTimeout(() => {
      timedOut = true;
      ctrl.abort();
      rejectTimeout?.(
        new CardoApiError(`Request timed out after ${timeoutMs}ms (${path})`, {
          code: "request_timeout",
          errClass: "upstream_timeout",
          httpStatus: 504,
        }),
      );
    }, timeoutMs);
  }

  let status: number;
  let text: string;
  const work = (async () => {
    const res = await fetchImpl(path, {
      method,
      headers,
      body,
      credentials: "same-origin",
      signal: ctrl.signal,
    });
    return { status: res.status, text: await res.text() };
  })();
  work.catch(() => undefined);

  try {
    const result = await Promise.race([work, timeoutPromise]);
    status = result.status;
    text = result.text;
  } catch (err) {
    if (timedOut) {
      throw new CardoApiError(
        `Request timed out after ${timeoutMs}ms (${path})`,
        {
          code: "request_timeout",
          errClass: "upstream_timeout",
          httpStatus: 504,
        },
      );
    }
    throw err;
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
    callerSignal?.removeEventListener("abort", onCallerAbort);
  }

  let parsed: unknown;
  try {
    parsed = text.length > 0 ? (JSON.parse(text) as unknown) : null;
  } catch {
    throw new CardoApiError(
      `Unexpected non-JSON response from ${path} (HTTP ${status})`,
      {
        code: `http_${status}`,
        errClass: status === 401 || status === 403 ? "auth_denied" : "internal",
        httpStatus: status,
      },
    );
  }

  return unwrapEnvelope<T>(parsed, status);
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
