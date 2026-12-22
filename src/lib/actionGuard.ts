import { useCallback, useEffect, useRef, useState } from 'react';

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

export interface ArmedSnapshot {
  key: string | null;
  expiresAt: number;
}

export function isArmedKeyActive(
  snapshot: ArmedSnapshot,
  key: string,
  nowMs: number = Date.now(),
): boolean {
  return snapshot.key !== null && snapshot.key === key && nowMs < snapshot.expiresAt;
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
  const armedRef = useRef(false);

  const disarm = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    armedRef.current = false;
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
    if (!armedRef.current) {
      armedRef.current = true;
      setArmed(true);
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
      timerRef.current = window.setTimeout(() => {
        timerRef.current = null;
        armedRef.current = false;
        setArmed(false);
      }, timeoutMs);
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
