import { useCallback, useSyncExternalStore } from 'react';

/**
 * Key-scoped external store backed by `useSyncExternalStore`.
 *
 * Updates to key `A` only notify subscribers of key `A`, preventing whole-dictionary
 * state updates (such as `sessions`, `commandBlocks`, `connectionLogs`, or terminal
 * dimensions) from re-rendering unrelated panes or `App`.
 */
export interface KeyedValueStore<V> {
  get: (key: string) => V | undefined;
  set: (key: string, value: V) => void;
  delete: (key: string) => void;
  /**
   * Synchronize the store from a full record snapshot. Only keys whose value changed
   * according to `isEqual` (or keys removed from `record`) notify their listeners.
   */
  syncRecord: (record: Record<string, V>) => void;
  clear: () => void;
  subscribeKey: (key: string, listener: () => void) => () => void;
}

export function createKeyedValueStore<V>(
  isEqual: (a: V | undefined, b: V | undefined) => boolean = Object.is,
): KeyedValueStore<V> {
  const values = new Map<string, V>();
  const keyListeners = new Map<string, Set<() => void>>();

  const notifyKey = (key: string) => {
    const set = keyListeners.get(key);
    if (!set || set.size === 0) return;
    for (const listener of set) {
      listener();
    }
  };

  return {
    get: (key: string) => values.get(key),

    set: (key: string, value: V) => {
      const prev = values.get(key);
      if (values.has(key) && isEqual(prev, value)) return;
      values.set(key, value);
      notifyKey(key);
    },

    delete: (key: string) => {
      if (!values.has(key)) return;
      values.delete(key);
      notifyKey(key);
    },

    syncRecord: (record: Record<string, V>) => {
      const changedKeys: string[] = [];
      for (const key of Array.from(values.keys())) {
        if (!Object.prototype.hasOwnProperty.call(record, key)) {
          values.delete(key);
          changedKeys.push(key);
        }
      }
      for (const [key, nextVal] of Object.entries(record)) {
        const prev = values.get(key);
        if (values.has(key) && isEqual(prev, nextVal)) continue;
        values.set(key, nextVal);
        changedKeys.push(key);
      }
      for (const key of changedKeys) {
        notifyKey(key);
      }
    },

    clear: () => {
      if (values.size === 0) return;
      const keys = Array.from(values.keys());
      values.clear();
      for (const key of keys) {
        notifyKey(key);
      }
    },

    subscribeKey: (key: string, listener: () => void) => {
      let set = keyListeners.get(key);
      if (!set) {
        set = new Set();
        keyListeners.set(key, set);
      }
      set.add(listener);
      return () => {
        const cur = keyListeners.get(key);
        if (!cur) return;
        cur.delete(listener);
        if (cur.size === 0) {
          keyListeners.delete(key);
        }
      };
    },
  };
}

const NOOP_SUBSCRIBE = () => () => {};

/**
 * Subscribe to a single key in a `KeyedValueStore` with zero unrelated re-renders.
 */
export function useKeyedValue<V>(
  store: KeyedValueStore<V>,
  key: string | null | undefined,
): V | undefined;
export function useKeyedValue<V>(
  store: KeyedValueStore<V>,
  key: string | null | undefined,
  fallback: V,
): V;
export function useKeyedValue<V>(
  store: KeyedValueStore<V>,
  key: string | null | undefined,
  fallback?: V,
): V | undefined {
  const subscribe = useCallback(
    (listener: () => void) => (key ? store.subscribeKey(key, listener) : NOOP_SUBSCRIBE()),
    [store, key],
  );
  const getSnapshot = useCallback(
    () => (key ? (store.get(key) ?? fallback) : fallback),
    [store, key, fallback],
  );
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}
