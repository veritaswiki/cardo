import { useCallback, useEffect, useRef, useState } from "preact/hooks";

export interface ResourceCacheEntry<T = unknown> {
  data: T;
  ts: number;
}

export interface UseResourceOptions {
  /** Optional SWR cache key enabling 0ms tab switches and hover prefetch. */
  cacheKey?: string;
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
  /** True only during initial cold fetch before any snapshot has loaded. */
  loading: boolean;
  /** True during cold load or explicit manual refresh; never true for silent SWR/polls. */
  refreshing: boolean;
  error: string | null;
  /** Manually trigger an abort-safe reload (sets `refreshing = true`). */
  reload: () => void;
}

export interface ShouldPollResourceOptions {
  pollEnabled?: boolean;
  pollIntervalMs?: number;
  visibilityState?: DocumentVisibilityState | string;
  online?: boolean;
}

/**
 * Pure boundary predicate deciding whether a scheduled background poll tick
 * should execute. Pauses polling when disabled, offline, hidden, or given a
 * non-finite / non-positive interval.
 */
export function shouldPollResource({
  pollEnabled = true,
  pollIntervalMs,
  visibilityState = "visible",
  online = true,
}: ShouldPollResourceOptions): boolean {
  if (!pollEnabled) return false;
  if (
    typeof pollIntervalMs !== "number" ||
    !Number.isFinite(pollIntervalMs) ||
    pollIntervalMs <= 0
  ) {
    return false;
  }
  if (online === false) return false;
  if (visibilityState !== "visible") return false;
  return true;
}

interface InflightPrefetch {
  controller: AbortController;
  epoch: number;
  promise: Promise<unknown>;
}

const EMPTY_DEPS: ReadonlyArray<unknown> = [];
const DEFAULT_PREFETCH_STALE_MS = 5000;

let prefetchEpoch = 0;
const resourceCache = new Map<string, ResourceCacheEntry>();
const inflightPrefetches = new Map<string, InflightPrefetch>();

export function getCachedResource<T>(
  cacheKey: string,
  maxAgeMs?: number,
  now: number = Date.now(),
): ResourceCacheEntry<T> | null {
  const entry = resourceCache.get(cacheKey);
  if (!entry) return null;
  if (maxAgeMs !== undefined && now - entry.ts > maxAgeMs) {
    return null;
  }
  return entry as ResourceCacheEntry<T>;
}

export function setCachedResource<T>(
  cacheKey: string,
  data: T,
  now: number = Date.now(),
): void {
  resourceCache.set(cacheKey, { data, ts: now });
}

/**
 * Invalidates SWR cache entries.
 * - Omit `cacheKey` to clear the entire cache.
 * - Pass a trailing `*` (e.g. `"cardo:logs:*"`) to invalidate by prefix.
 * - Pass an exact key to invalidate a single resource.
 */
export function invalidateResourceCache(cacheKey?: string): void {
  if (cacheKey === undefined) {
    resourceCache.clear();
    for (const inflight of inflightPrefetches.values()) {
      inflight.controller.abort();
    }
    inflightPrefetches.clear();
    return;
  }
  if (cacheKey.endsWith("*")) {
    const prefix = cacheKey.slice(0, -1);
    for (const key of resourceCache.keys()) {
      if (key.startsWith(prefix)) {
        resourceCache.delete(key);
      }
    }
    for (const [key, inflight] of inflightPrefetches.entries()) {
      if (key.startsWith(prefix)) {
        inflight.controller.abort();
        inflightPrefetches.delete(key);
      }
    }
    return;
  }
  resourceCache.delete(cacheKey);
  const inflight = inflightPrefetches.get(cacheKey);
  if (inflight) {
    inflight.controller.abort();
    inflightPrefetches.delete(cacheKey);
  }
}

/**
 * Warms the SWR cache ahead of navigation (e.g. on tab hover/focus).
 * Deduplicates concurrent prefetches, respects freshness TTL, and never throws.
 */
export function prefetchResource<T>(
  cacheKey: string,
  fetcher: (signal: AbortSignal) => Promise<T>,
  options: { staleMs?: number; now?: number } = {},
): Promise<T | null> {
  const staleMs = options.staleMs ?? DEFAULT_PREFETCH_STALE_MS;
  const cached = getCachedResource<T>(cacheKey, staleMs, options.now);
  if (cached) {
    return Promise.resolve(cached.data);
  }

  const existing = inflightPrefetches.get(cacheKey);
  if (existing && !existing.controller.signal.aborted) {
    return existing.promise
      .then((val) => (existing.controller.signal.aborted ? null : (val as T)))
      .catch(() => null);
  }

  const controller = new AbortController();
  const epoch = ++prefetchEpoch;
  const entry: InflightPrefetch = {
    controller,
    epoch,
    promise: Promise.resolve(null),
  };

  const promise = fetcher(controller.signal).then((data) => {
    const current = inflightPrefetches.get(cacheKey);
    if (
      controller.signal.aborted ||
      current !== entry ||
      current.epoch !== epoch
    ) {
      return null;
    }
    setCachedResource(cacheKey, data);
    return data;
  });

  entry.promise = promise;
  inflightPrefetches.set(cacheKey, entry);

  return promise
    .then((data) => (controller.signal.aborted ? null : data))
    .catch(() => null)
    .finally(() => {
      if (inflightPrefetches.get(cacheKey) === entry) {
        inflightPrefetches.delete(cacheKey);
      }
    });
}

/**
 * Abort-safe, request-sequence-guarded SWR async resource hook supporting
 * instant cached hydration, hover prefetch reuse, manual refresh, explicit
 * `Object.is` dependency tracking, and silent visibility-aware polling.
 */
export function useResource<T>(
  fetcher: (signal: AbortSignal) => Promise<T>,
  options: UseResourceOptions = {},
): UseResourceResult<T> {
  const {
    cacheKey,
    refreshSeq = 0,
    deps = EMPTY_DEPS,
    pollIntervalMs,
    pollEnabled = true,
    errorFallback = "Failed to load resource",
  } = options;

  const initialEntry = cacheKey ? getCachedResource<T>(cacheKey) : null;

  const [data, setData] = useState<T | null>(() =>
    initialEntry ? initialEntry.data : null,
  );
  const [loading, setLoading] = useState<boolean>(() => !initialEntry);
  const [refreshing, setRefreshing] = useState<boolean>(() => !initialEntry);
  const [error, setError] = useState<string | null>(null);

  const mountedRef = useRef<boolean>(false);
  const hasDataRef = useRef<boolean>(Boolean(initialEntry));
  const inFlightRef = useRef<boolean>(false);
  const reqSeqRef = useRef<number>(0);
  const controllerRef = useRef<AbortController | null>(null);
  const fetcherRef = useRef(fetcher);
  const fallbackRef = useRef(errorFallback);
  const cacheKeyRef = useRef<string | undefined>(cacheKey);
  const prevCacheKeyRef = useRef<string | undefined>(cacheKey);
  const prevRefreshSeqRef = useRef<number>(refreshSeq);

  fetcherRef.current = fetcher;
  fallbackRef.current = errorFallback;
  cacheKeyRef.current = cacheKey;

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

  const execute = useCallback(async (mode: "manual" | "revalidate" | "poll") => {
    if (mode === "poll" && inFlightRef.current) {
      return;
    }

    controllerRef.current?.abort();
    const ctrl = new AbortController();
    controllerRef.current = ctrl;

    const seq = ++reqSeqRef.current;
    const activeKey = cacheKeyRef.current;
    inFlightRef.current = true;

    if (mode === "manual") {
      setRefreshing(true);
      if (!hasDataRef.current) {
        setLoading(true);
      }
    }

    try {
      const pendingPrefetch =
        mode !== "manual" && activeKey
          ? inflightPrefetches.get(activeKey)
          : undefined;
      let next: T;
      if (pendingPrefetch && !pendingPrefetch.controller.signal.aborted) {
        const prefetched = await pendingPrefetch.promise;
        if (!mountedRef.current || ctrl.signal.aborted || seq !== reqSeqRef.current) {
          return;
        }
        next = pendingPrefetch.controller.signal.aborted
          ? await fetcherRef.current(ctrl.signal)
          : (prefetched as T);
      } else {
        next = await fetcherRef.current(ctrl.signal);
      }

      if (!mountedRef.current || ctrl.signal.aborted || seq !== reqSeqRef.current) {
        return;
      }
      if (activeKey) {
        setCachedResource(activeKey, next);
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
    const isExplicitRefresh = refreshSeq !== prevRefreshSeqRef.current;
    prevRefreshSeqRef.current = refreshSeq;

    const cacheKeyChanged = cacheKey !== prevCacheKeyRef.current;
    prevCacheKeyRef.current = cacheKey;

    const cached = cacheKey ? getCachedResource<T>(cacheKey) : null;
    if (cached && !isExplicitRefresh) {
      hasDataRef.current = true;
      setData(cached.data);
      setLoading(false);
      setError(null);
      void execute("revalidate");
    } else {
      if (cacheKeyChanged && !cached) {
        hasDataRef.current = false;
        setLoading(true);
      }
      void execute("manual");
    }

    return () => {
      controllerRef.current?.abort();
    };
  }, [execute, refreshSeq, depsVersion, cacheKey]);

  useEffect(() => {
    if (
      !pollEnabled ||
      typeof pollIntervalMs !== "number" ||
      !Number.isFinite(pollIntervalMs) ||
      pollIntervalMs <= 0
    ) {
      return undefined;
    }
    const interval = window.setInterval(() => {
      const visibilityState =
        typeof document === "undefined" ? "visible" : document.visibilityState;
      const online =
        typeof navigator === "undefined" ? true : navigator.onLine !== false;
      if (
        shouldPollResource({
          pollEnabled,
          pollIntervalMs,
          visibilityState,
          online,
        })
      ) {
        void execute("poll");
      }
    }, pollIntervalMs);
    return () => window.clearInterval(interval);
  }, [execute, refreshSeq, depsVersion, cacheKey, pollIntervalMs, pollEnabled]);

  const reload = useCallback(() => {
    void execute("manual");
  }, [execute]);

  return { data, loading, refreshing, error, reload };
}
