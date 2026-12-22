// @vitest-environment jsdom
import { act, renderHook } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import {
  extractIpcErrorMessage,
  useArmedAction,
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
});
