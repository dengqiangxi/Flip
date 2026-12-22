import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';

export const DEFAULT_ARMED_TIMEOUT_MS = 4000;

export function extractIpcErrorMessage(err: unknown): string {
  if (typeof err === 'string') return err;
  if (err && typeof err === 'object') {
    const obj = err as { detail?: unknown; message?: unknown; error?: unknown };
    if (typeof obj.detail === 'string' && obj.detail.trim()) return obj.detail;
    if (typeof obj.message === 'string' && obj.message.trim()) return obj.message;
    if (typeof obj.error === 'string' && obj.error.trim()) return obj.error;
  }
  return String(err);
}

export interface GuardedActionOptions<T> {
  key: string;
  inFlightKeys: Set<string>;
  onPendingChange?: (key: string, pending: boolean) => void;
  action: () => Promise<T>;
  onError?: (message: string, err: unknown) => void;
}

export async function runGuardedAction<T>(
  opts: GuardedActionOptions<T>,
): Promise<{ ok: true; value: T } | { ok: false; skipped?: boolean; error?: string }> {
  if (opts.inFlightKeys.has(opts.key)) {
    return { ok: false, skipped: true };
  }
  opts.inFlightKeys.add(opts.key);
  opts.onPendingChange?.(opts.key, true);
  try {
    const value = await opts.action();
    return { ok: true, value };
  } catch (err) {
    const message = extractIpcErrorMessage(err);
    opts.onError?.(message, err);
    return { ok: false, error: message };
  } finally {
    opts.inFlightKeys.delete(opts.key);
    opts.onPendingChange?.(opts.key, false);
  }
}

type FormValue = string | number | boolean | null | undefined;

// Capture the populated fields once per opening, including prefilled edit forms.
export function useDirtyFields(open: boolean, fields: readonly FormValue[]): boolean {
  const initial = useRef<readonly FormValue[] | null>(null);
  useLayoutEffect(() => {
    if (!open) initial.current = null;
    else initial.current ??= fields;
  }, [open, fields]);
  const baseline = initial.current;
  return open && baseline !== null &&
    (baseline.length !== fields.length || fields.some((value, i) => value !== baseline[i]));
}

export interface UseAsyncActionOptions {
  key?: string;
}

export interface AsyncActionRunOptions {
  onError?: (message: string, err: unknown) => void;
}

export function useAsyncAction(options: UseAsyncActionOptions = {}) {
  const actionKey = options.key ?? 'default';
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inFlightKeysRef = useRef<Set<string>>(new Set());
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const clearError = useCallback(() => {
    if (mountedRef.current) setError(null);
  }, []);

  const run = useCallback(
    async <T,>(
      action: () => Promise<T>,
      runOpts?: AsyncActionRunOptions,
    ): Promise<{ ok: true; value: T } | { ok: false; skipped?: boolean; error?: string }> => {
      return runGuardedAction({
        key: actionKey,
        inFlightKeys: inFlightKeysRef.current,
        onPendingChange: (_k, isPending) => {
          if (!mountedRef.current) return;
          if (isPending) setError(null);
          setPending(isPending);
        },
        action,
        onError: (message, err) => {
          if (mountedRef.current) setError(message);
          runOpts?.onError?.(message, err);
        },
      });
    },
    [actionKey],
  );

  return {
    pending,
    error,
    clearError,
    run,
  };
}

export interface UseArmedActionOptions {
  timeoutMs?: number;
  onConfirm: () => Promise<void> | void;
}

export function useArmedAction({
  timeoutMs = DEFAULT_ARMED_TIMEOUT_MS,
  onConfirm,
}: UseArmedActionOptions) {
  const [armed, setArmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const timerRef = useRef<number | null>(null);
  const busyRef = useRef(false);
  const expiresAt = useRef(0);

  const disarm = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    expiresAt.current = 0;
    setArmed(false);
  }, []);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const trigger = useCallback(async () => {
    if (busyRef.current) return;
    const now = Date.now();
    if (now >= expiresAt.current) {
      expiresAt.current = now + timeoutMs;
      setArmed(true);
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
      timerRef.current = window.setTimeout(disarm, timeoutMs);
      return;
    }

    disarm();
    busyRef.current = true;
    setBusy(true);
    try {
      await onConfirm();
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }, [disarm, onConfirm, timeoutMs]);

  return {
    armed,
    busy,
    trigger,
    disarm,
  };
}
