// @vitest-environment jsdom
import { act, renderHook } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_ARMED_TIMEOUT_MS,
  extractIpcErrorMessage,
  useArmedAction,
  useAsyncAction,
  useDirtyFields,
  runGuardedAction,
} from './actionGuard';

describe('actionGuard helpers', () => {
  it('extracts structured IPC error details cleanly', () => {
    expect(extractIpcErrorMessage({ detail: 'SSH auth timeout' })).toBe('SSH auth timeout');
    expect(extractIpcErrorMessage(new Error('Network down'))).toBe('Network down');
    expect(extractIpcErrorMessage('raw error')).toBe('raw error');
  });

  it('suppresses duplicate concurrent invocations and clears busy state on error', async () => {
    const inFlight = new Set<string>();
    const pendingLog: Array<[string, boolean]> = [];
    const errors: string[] = [];

    let rejectFirst!: (err: unknown) => void;
    const firstPromise = runGuardedAction({
      key: 'host-1',
      inFlightKeys: inFlight,
      onPendingChange: (k, p) => pendingLog.push([k, p]),
      action: () =>
        new Promise<void>((_res, rej) => {
          rejectFirst = rej;
        }),
      onError: (msg) => errors.push(msg),
    });

    const duplicate = await runGuardedAction({
      key: 'host-1',
      inFlightKeys: inFlight,
      onPendingChange: (k, p) => pendingLog.push([k, p]),
      action: vi.fn().mockResolvedValue('ok'),
    });
    expect(duplicate).toEqual({ ok: false, skipped: true });

    rejectFirst({ detail: 'Key passphrase expired' });
    const firstResult = await firstPromise;
    expect(firstResult).toEqual({ ok: false, error: 'Key passphrase expired' });
    expect(errors).toEqual(['Key passphrase expired']);
    expect(pendingLog).toEqual([
      ['host-1', true],
      ['host-1', false],
    ]);
    expect(inFlight.size).toBe(0);
  });

  it('requires a fresh confirmation when a timer is delayed by sleep', async () => {
    const clock = vi.spyOn(Date, 'now').mockReturnValue(1000);
    const confirm = vi.fn();
    const { result, unmount } = renderHook(() => useArmedAction({ onConfirm: confirm }));
    try {
      await act(() => result.current.trigger());
      clock.mockReturnValue(6000);
      await act(() => result.current.trigger());
      expect(confirm).not.toHaveBeenCalled();
      await act(() => result.current.trigger());
      expect(confirm).toHaveBeenCalledTimes(1);
    } finally {
      unmount();
      clock.mockRestore();
    }
  });

  it('auto-disarms useArmedAction after the 4s timeout and confirms on second click within window', async () => {
    vi.useFakeTimers();
    try {
      const confirm = vi.fn().mockResolvedValue(undefined);
      const { result, unmount } = renderHook(() =>
        useArmedAction({ timeoutMs: DEFAULT_ARMED_TIMEOUT_MS, onConfirm: confirm }),
      );

      expect(result.current.armed).toBe(false);
      await act(async () => {
        await result.current.trigger();
      });
      expect(result.current.armed).toBe(true);
      expect(confirm).not.toHaveBeenCalled();

      // Timeout expires -> disarms automatically
      act(() => {
        vi.advanceTimersByTime(DEFAULT_ARMED_TIMEOUT_MS + 10);
      });
      expect(result.current.armed).toBe(false);

      // Re-arm and confirm before timeout
      await act(async () => {
        await result.current.trigger();
      });
      expect(result.current.armed).toBe(true);

      await act(async () => {
        await result.current.trigger();
      });
      expect(confirm).toHaveBeenCalledTimes(1);
      expect(result.current.armed).toBe(false);

      unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it('deduplicates concurrent invocations and tracks pending/error state in useAsyncAction', async () => {
    let resolveFirst!: (val: string) => void;
    const firstAction = vi.fn(
      () =>
        new Promise<string>((res) => {
          resolveFirst = res;
        }),
    );
    const duplicateAction = vi.fn().mockResolvedValue('duplicate');

    const { result, unmount } = renderHook(() => useAsyncAction({ key: 'save-test' }));
    expect(result.current.pending).toBe(false);
    expect(result.current.error).toBeNull();

    let firstPromise!: ReturnType<typeof result.current.run<string>>;
    act(() => {
      firstPromise = result.current.run(firstAction);
    });
    expect(result.current.pending).toBe(true);
    expect(firstAction).toHaveBeenCalledTimes(1);

    let duplicateResult: unknown;
    await act(async () => {
      duplicateResult = await result.current.run(duplicateAction);
    });
    expect(duplicateResult).toEqual({ ok: false, skipped: true });
    expect(duplicateAction).not.toHaveBeenCalled();

    await act(async () => {
      resolveFirst('saved');
      const res = await firstPromise;
      expect(res).toEqual({ ok: true, value: 'saved' });
    });
    expect(result.current.pending).toBe(false);
    expect(result.current.error).toBeNull();

    // Error handling and clearError
    await act(async () => {
      const res = await result.current.run(async () => {
        throw { detail: 'IPC save failed' };
      });
      expect(res).toEqual({ ok: false, error: 'IPC save failed' });
    });
    expect(result.current.pending).toBe(false);
    expect(result.current.error).toBe('IPC save failed');

    act(() => {
      result.current.clearError();
    });
    expect(result.current.error).toBeNull();

    unmount();
  });
});

it('tracks changes and reversions against each newly opened form', () => {
  const { result, rerender } = renderHook(
    ({ open, label, enabled }) => useDirtyFields(open, [label, enabled]),
    { initialProps: { open: true, label: 'A', enabled: false } },
  );
  expect(result.current).toBe(false);
  rerender({ open: true, label: 'A', enabled: true });
  expect(result.current).toBe(true);
  rerender({ open: true, label: 'A', enabled: false });
  expect(result.current).toBe(false);
  rerender({ open: false, label: 'A', enabled: false });
  rerender({ open: true, label: 'B', enabled: true });
  expect(result.current).toBe(false);
  rerender({ open: true, label: 'C', enabled: true });
  expect(result.current).toBe(true);
});
