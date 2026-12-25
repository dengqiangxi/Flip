import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { WebglContextPool } from './webglPool';

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

function makeClient(id: string, initialVisible = true) {
  let visible = initialVisible;
  const attach = vi.fn(() => true);
  const detach = vi.fn();
  return {
    id,
    setVisible: (v: boolean) => {
      visible = v;
    },
    client: {
      id,
      isVisible: () => visible,
      attach,
      detach,
    },
    attach,
    detach,
  };
}

describe('WebglContextPool', () => {
  it('enforces LRU cap and prefers evicting hidden contexts before oldest visible ones', () => {
    const pool = new WebglContextPool({ maxContexts: 2, hideReleaseDelayMs: 1500 });
    const a = makeClient('a', true);
    const b = makeClient('b', true);
    const c = makeClient('c', true);
    pool.register(a.client);
    pool.register(b.client);
    pool.register(c.client);

    expect(pool.markVisible('a')).toBe(true);
    expect(pool.markVisible('b')).toBe(true);
    expect(pool.getActiveCount()).toBe(2);

    // Touch `a` so `b` is now LRU; mark `b` hidden (not yet expired)
    pool.touch('a');
    b.setVisible(false);
    pool.markHidden('b');

    // Attaching `c` must evict `b` (hidden & LRU) and keep `a` attached
    expect(pool.markVisible('c')).toBe(true);
    expect(pool.isAttached('a')).toBe(true);
    expect(pool.isAttached('b')).toBe(false);
    expect(pool.isAttached('c')).toBe(true);
    expect(b.detach).toHaveBeenCalledTimes(1);
  });

  it('releases hidden contexts after 1.5s and cancels release if visible again before deadline', () => {
    const pool = new WebglContextPool({ maxContexts: 4, hideReleaseDelayMs: 1500 });
    const a = makeClient('a', true);
    pool.register(a.client);
    pool.markVisible('a');
    expect(pool.isAttached('a')).toBe(true);

    // Hide briefly then show again before 1.5s -> should NOT detach
    a.setVisible(false);
    pool.markHidden('a');
    vi.advanceTimersByTime(1000);
    a.setVisible(true);
    pool.markVisible('a');
    vi.advanceTimersByTime(1000);
    expect(pool.isAttached('a')).toBe(true);
    expect(a.detach).not.toHaveBeenCalled();

    // Hide for full 1.5s -> detaches cleanly
    a.setVisible(false);
    pool.markHidden('a');
    vi.advanceTimersByTime(1500);
    expect(pool.isAttached('a')).toBe(false);
    expect(a.detach).toHaveBeenCalledTimes(1);

    // Visible again -> reattaches
    a.setVisible(true);
    pool.markVisible('a');
    expect(pool.isAttached('a')).toBe(true);
    expect(a.attach).toHaveBeenCalledTimes(2);
  });

  it('recovers from context loss with exponential backoff and disables after exhausting retries', () => {
    const pool = new WebglContextPool({
      maxContexts: 4,
      recoveryBackoffMs: [250, 750],
      stableResetMs: 10_000,
    });
    const a = makeClient('a', true);
    pool.register(a.client);
    pool.markVisible('a');
    expect(a.attach).toHaveBeenCalledTimes(1);

    // 1st context loss -> recovers after 250ms
    pool.notifyContextLost('a');
    expect(pool.isAttached('a')).toBe(false);
    vi.advanceTimersByTime(249);
    expect(pool.isAttached('a')).toBe(false);
    vi.advanceTimersByTime(1);
    expect(pool.isAttached('a')).toBe(true);
    expect(a.attach).toHaveBeenCalledTimes(2);

    // 2nd rapid loss -> recovers after 750ms
    pool.notifyContextLost('a');
    vi.advanceTimersByTime(750);
    expect(pool.isAttached('a')).toBe(true);
    expect(a.attach).toHaveBeenCalledTimes(3);

    // 3rd rapid loss exceeds backoff list -> permanently falls back to DOM
    pool.notifyContextLost('a');
    vi.advanceTimersByTime(10_000);
    expect(pool.isAttached('a')).toBe(false);
    expect(pool.markVisible('a')).toBe(false);
  });
});
