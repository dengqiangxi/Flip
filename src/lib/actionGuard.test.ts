import { describe, expect, it, vi } from 'vitest';
import {
  extractIpcErrorMessage,
  isArmedKeyActive,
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

  it('validates armed key expiration and mismatch', () => {
    const snap = { key: 'clear-audit', expiresAt: 5000 };
    expect(isArmedKeyActive(snap, 'clear-audit', 4999)).toBe(true);
    expect(isArmedKeyActive(snap, 'clear-audit', 5000)).toBe(false);
    expect(isArmedKeyActive(snap, 'other-key', 1000)).toBe(false);
  });
});
