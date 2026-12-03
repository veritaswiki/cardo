import { useCallback, useEffect, useRef, useState } from "preact/hooks";

export interface CopyFeedbackState {
  copiedKey: string | null;
  copyError: string | null;
  copy: (text: string, key?: string) => Promise<boolean>;
  clearCopyError: () => void;
}

const DEFAULT_RESET_MS = 1800;

/**
 * Safe clipboard write hook with graceful non-HTTPS / Tailnet error fallback,
 * sequence-guarded overlapping copies, and post-unmount timer/state safety.
 */
export function useCopyFeedback(resetMs = DEFAULT_RESET_MS): CopyFeedbackState {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [copyError, setCopyError] = useState<string | null>(null);
  const mountedRef = useRef<boolean>(false);
  const copySeqRef = useRef<number>(0);
  const timerRef = useRef<number | null>(null);

  const clearTimer = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      copySeqRef.current += 1;
      clearTimer();
    };
  }, [clearTimer]);

  const copy = useCallback(
    async (text: string, key = "default"): Promise<boolean> => {
      clearTimer();
      const seq = ++copySeqRef.current;
      try {
        if (
          typeof navigator === "undefined" ||
          !navigator.clipboard ||
          typeof navigator.clipboard.writeText !== "function"
        ) {
          throw new Error("Clipboard API unavailable");
        }
        await navigator.clipboard.writeText(text);
        if (!mountedRef.current || seq !== copySeqRef.current) {
          return false;
        }
        setCopyError(null);
        setCopiedKey(key);
        timerRef.current = window.setTimeout(() => {
          timerRef.current = null;
          if (mountedRef.current && seq === copySeqRef.current) {
            setCopiedKey((current) => (current === key ? null : current));
          }
        }, resetMs);
        return true;
      } catch {
        if (!mountedRef.current || seq !== copySeqRef.current) {
          return false;
        }
        setCopiedKey(null);
        setCopyError(
          "Clipboard write unavailable on this origin; select and copy manually.",
        );
        return false;
      }
    },
    [clearTimer, resetMs],
  );

  const clearCopyError = useCallback(() => {
    setCopyError(null);
  }, []);

  return { copiedKey, copyError, copy, clearCopyError };
}
