import { describe, expect, it, vi } from 'vitest';
import { createValueStore } from './valueStore';

describe('createValueStore', () => {
  it('notifies subscribers only on changes per the equality fn', () => {
    const store = createValueStore<{ a: number } | null>(
      null,
      (x, y) => x === y || (x !== null && y !== null && x.a === y.a),
    );
    const listener = vi.fn();
    const unsub = store.subscribe(listener);
    store.set({ a: 1 });
    expect(listener).toHaveBeenCalledTimes(1);
    store.set({ a: 1 });
    expect(listener).toHaveBeenCalledTimes(1);
    store.set(null);
    expect(listener).toHaveBeenCalledTimes(2);
    expect(store.get()).toBeNull();
    unsub();
    store.set({ a: 2 });
    expect(listener).toHaveBeenCalledTimes(2);
    expect(store.get()).toEqual({ a: 2 });
  });
});
