/**
 * Minimal external store for high-frequency UI state (e.g. inline ghost suggestion position)
 * that must update without re-rendering a large parent component. Consumers subscribe via
 * `useSyncExternalStore`; `set` is a no-op when the value is equal to the current one.
 */
export interface ValueStore<T> {
  get: () => T;
  set: (next: T) => void;
  subscribe: (listener: () => void) => () => void;
}

export function createValueStore<T>(
  initial: T,
  isEqual: (a: T, b: T) => boolean = Object.is,
): ValueStore<T> {
  let value = initial;
  const listeners = new Set<() => void>();
  return {
    get: () => value,
    set: (next: T) => {
      if (isEqual(value, next)) return;
      value = next;
      for (const listener of listeners) listener();
    },
    subscribe: (listener: () => void) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}
