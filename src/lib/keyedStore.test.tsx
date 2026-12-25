// @vitest-environment jsdom
import React from 'react';
import { act, cleanup, render } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createKeyedValueStore, useKeyedValue } from './keyedStore';

afterEach(() => {
  cleanup();
});

describe('KeyedValueStore', () => {
  it('notifies only subscribers of changed keys and skips unrelated components', () => {
    const store = createKeyedValueStore<{ count: number }>();
    store.set('s1', { count: 1 });
    store.set('s2', { count: 10 });

    const renderA = vi.fn();
    const renderB = vi.fn();

    const Consumer: React.FC<{ id: string; spy: (v: number | undefined) => void }> = ({
      id,
      spy,
    }) => {
      const val = useKeyedValue(store, id);
      spy(val?.count);
      return <div data-testid={id}>{val?.count ?? 'none'}</div>;
    };

    const { getByTestId } = render(
      <>
        <Consumer id="s1" spy={renderA} />
        <Consumer id="s2" spy={renderB} />
      </>,
    );

    expect(renderA).toHaveBeenCalledTimes(1);
    expect(renderB).toHaveBeenCalledTimes(1);

    act(() => {
      store.set('s1', { count: 2 });
    });

    expect(getByTestId('s1').textContent).toBe('2');
    expect(renderA).toHaveBeenCalledTimes(2);
    expect(renderB).toHaveBeenCalledTimes(1);
  });

  it('syncRecord diffs keys and respects custom equality', () => {
    const dimsStore = createKeyedValueStore<{ cols: number; rows: number }>(
      (a, b) => a?.cols === b?.cols && a?.rows === b?.rows,
    );
    const l1 = vi.fn();
    const l2 = vi.fn();
    const unsub1 = dimsStore.subscribeKey('s1', l1);
    const unsub2 = dimsStore.subscribeKey('s2', l2);

    dimsStore.syncRecord({
      s1: { cols: 80, rows: 24 },
      s2: { cols: 120, rows: 40 },
    });
    expect(l1).toHaveBeenCalledTimes(1);
    expect(l2).toHaveBeenCalledTimes(1);

    // Identical value for s1 (new object ref) must NOT notify l1; s2 changed -> notifies l2 only
    dimsStore.syncRecord({
      s1: { cols: 80, rows: 24 },
      s2: { cols: 100, rows: 30 },
    });
    expect(l1).toHaveBeenCalledTimes(1);
    expect(l2).toHaveBeenCalledTimes(2);

    // Removing s2 notifies l2 and clears its value
    dimsStore.syncRecord({
      s1: { cols: 80, rows: 24 },
    });
    expect(l1).toHaveBeenCalledTimes(1);
    expect(l2).toHaveBeenCalledTimes(3);
    expect(dimsStore.get('s2')).toBeUndefined();

    unsub1();
    unsub2();
  });
});
