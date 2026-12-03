import { useCallback, useEffect, useRef, useState } from "react";

export interface UseResourceOptions {
  /** Monotonic external refresh counter (e.g. top-bar manual refresh). */
  refreshSeq?: number;
  /** Dependency list that triggers a fresh abort-safe fetch when values change. */
  deps?: ReadonlyArray<unknown>;
  /** Optional silent background polling interval in milliseconds. */
  pollIntervalMs?: number;
  /** Enables or pauses background polling when `pollIntervalMs` is set. */
  pollEnabled?: boolean;
  /** Fallback error message when a non-Error value is thrown. */
  errorFallback?: string;
}

export interface UseResourceResult<T> {
  data: T | null;
  /** True only during initial fetch before any snapshot has loaded. */
  loading: boolean;
  /** True during initial load or explicit manual refresh; never true for silent polls. */
  refreshing: boolean;
  error: string | null;
  /** Manually trigger an abort-safe reload (sets `refreshing = true`). */
  reload: () => void;
}

const EMPTY_DEPS: ReadonlyArray<unknown> = [];

/**
 * Abort-safe, request-sequence-guarded async resource hook supporting initial
 * load, manual refresh, explicit dependency tracking, and silent background
 * polling without spinner jitter or unstable-fetcher re-fetch loops.
 */
export function useResource<T>(
  fetcher: (signal: AbortSignal) => Promise<T>,
  options: UseResourceOptions = {},
): UseResourceResult<T> {
  const {
    refreshSeq = 0,
    deps = EMPTY_DEPS,
    pollIntervalMs,
    pollEnabled = true,
    errorFallback = "Failed to load resource",
  } = options;

  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const mountedRef = useRef<boolean>(false);
  const hasDataRef = useRef<boolean>(false);
  const inFlightRef = useRef<boolean>(false);
  const reqSeqRef = useRef<number>(0);
  const controllerRef = useRef<AbortController | null>(null);
  const fetcherRef = useRef(fetcher);
  const fallbackRef = useRef(errorFallback);

  fetcherRef.current = fetcher;
  fallbackRef.current = errorFallback;

  const prevDepsRef = useRef<ReadonlyArray<unknown>>(deps);
  const depsVersionRef = useRef<number>(0);
  if (
    prevDepsRef.current.length !== deps.length ||
    deps.some((val, i) => !Object.is(val, prevDepsRef.current[i]))
  ) {
    prevDepsRef.current = deps;
    depsVersionRef.current += 1;
  }
  const depsVersion = depsVersionRef.current;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      controllerRef.current?.abort();
      controllerRef.current = null;
      inFlightRef.current = false;
    };
  }, []);

  const execute = useCallback(async (mode: "manual" | "poll") => {
    if (mode === "poll" && inFlightRef.current) {
      return;
    }

    controllerRef.current?.abort();
    const ctrl = new AbortController();
    controllerRef.current = ctrl;

    const seq = ++reqSeqRef.current;
    inFlightRef.current = true;

    if (mode === "manual") {
      setRefreshing(true);
      if (!hasDataRef.current) {
        setLoading(true);
      }
    }

    try {
      const next = await fetcherRef.current(ctrl.signal);
      if (!mountedRef.current || ctrl.signal.aborted || seq !== reqSeqRef.current) {
        return;
      }
      hasDataRef.current = true;
      setData(next);
      setError(null);
    } catch (err) {
      if (!mountedRef.current || ctrl.signal.aborted || seq !== reqSeqRef.current) {
        return;
      }
      setError(err instanceof Error ? err.message : fallbackRef.current);
    } finally {
      if (seq === reqSeqRef.current) {
        inFlightRef.current = false;
        if (controllerRef.current === ctrl) {
          controllerRef.current = null;
        }
        if (mountedRef.current) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    }
  }, []);

  useEffect(() => {
    void execute("manual");
    return () => {
      controllerRef.current?.abort();
    };
  }, [execute, refreshSeq, depsVersion]);

  useEffect(() => {
    if (!pollIntervalMs || pollIntervalMs <= 0 || !pollEnabled) {
      return undefined;
    }
    const interval = window.setInterval(() => {
      if (typeof document === "undefined" || document.visibilityState === "visible") {
        void execute("poll");
      }
    }, pollIntervalMs);
    return () => window.clearInterval(interval);
  }, [execute, refreshSeq, depsVersion, pollIntervalMs, pollEnabled]);

  const reload = useCallback(() => {
    void execute("manual");
  }, [execute]);

  return { data, loading, refreshing, error, reload };
}
