import { useCallback, useEffect, useRef, useState } from "preact/hooks";

export interface ResourceCacheEntry<T = unknown> {
  data: T;
  ts: number;
}

export interface UseResourceOptions {
  cacheKey?: string;
  refreshSeq?: number;
  deps?: ReadonlyArray<unknown>;
  pollIntervalMs?: number;
  pollEnabled?: boolean;
  errorFallback?: string;
}

export interface UseResourceResult<T> {
  data: T | null;
  loading: boolean;
  refreshing: boolean;
  error: string | null;
  reload: () => void;
}

export interface ShouldPollResourceOptions {
  pollEnabled?: boolean;
  pollIntervalMs?: number;
  visibilityState?: DocumentVisibilityState | string;
  online?: boolean;
}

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
export const MAX_RESOURCE_CACHE_ENTRIES = 64;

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
  resourceCache.delete(cacheKey);
  resourceCache.set(cacheKey, entry);
  return entry as ResourceCacheEntry<T>;
}

export function setCachedResource<T>(
  cacheKey: string,
  data: T,
  now: number = Date.now(),
): void {
  if (resourceCache.has(cacheKey)) {
    resourceCache.delete(cacheKey);
  }
  resourceCache.set(cacheKey, { data, ts: now });
  while (resourceCache.size > MAX_RESOURCE_CACHE_ENTRIES) {
    const oldestKey = resourceCache.keys().next().value;
    if (oldestKey === undefined) break;
    resourceCache.delete(oldestKey);
  }
}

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
      let next: T | undefined;
      let hasPrefetched = false;
      if (pendingPrefetch && !pendingPrefetch.controller.signal.aborted) {
        try {
          const prefetched = await pendingPrefetch.promise;
          if (!mountedRef.current || ctrl.signal.aborted || seq !== reqSeqRef.current) {
            return;
          }
          if (
            !pendingPrefetch.controller.signal.aborted &&
            prefetched !== null &&
            prefetched !== undefined
          ) {
            next = prefetched as T;
            hasPrefetched = true;
          }
        } catch {
          if (!mountedRef.current || ctrl.signal.aborted || seq !== reqSeqRef.current) {
            return;
          }
        }
      }
      if (!hasPrefetched) {
        next = await fetcherRef.current(ctrl.signal);
      }

      if (!mountedRef.current || ctrl.signal.aborted || seq !== reqSeqRef.current) {
        return;
      }
      const resolved = next as T;
      if (activeKey) {
        setCachedResource(activeKey, resolved);
      }
      hasDataRef.current = true;
      setData(resolved);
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
