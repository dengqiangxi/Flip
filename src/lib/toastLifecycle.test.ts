import { describe, expect, it } from 'vitest';
import { enqueueToast, getToastTimeoutMs, MAX_VISIBLE_TOASTS } from './toastLifecycle';
import type { ToastMessage } from '../components/ui/Controls';

describe('toastLifecycle', () => {
  it('returns tone-aware auto-dismiss timeouts', () => {
    expect(getToastTimeoutMs('ok')).toBe(3200);
    expect(getToastTimeoutMs('info')).toBe(3200);
    expect(getToastTimeoutMs(undefined)).toBe(3200);
    expect(getToastTimeoutMs('warn')).toBe(6000);
    expect(getToastTimeoutMs('danger')).toBeNull();
  });

  it('caps visible toasts at 5 and evicts oldest non-danger toast first', () => {
    const initial: ToastMessage[] = [
      { id: 'd1', text: 'err 1', tone: 'danger' },
      { id: 'i1', text: 'info 1', tone: 'info' },
      { id: 'd2', text: 'err 2', tone: 'danger' },
      { id: 'w1', text: 'warn 1', tone: 'warn' },
      { id: 'o1', text: 'ok 1', tone: 'ok' },
    ];
    expect(initial).toHaveLength(MAX_VISIBLE_TOASTS);

    const after1 = enqueueToast(initial, { id: 'i2', text: 'info 2', tone: 'info' });
    expect(after1.map((t) => t.id)).toEqual(['d1', 'd2', 'w1', 'o1', 'i2']);

    const after2 = enqueueToast(after1, { id: 'd3', text: 'err 3', tone: 'danger' });
    expect(after2.map((t) => t.id)).toEqual(['d1', 'd2', 'o1', 'i2', 'd3']);
  });

  it('evicts the oldest danger toast only when all existing toasts are danger', () => {
    const allDanger: ToastMessage[] = [
      { id: 'd1', text: 'err 1', tone: 'danger' },
      { id: 'd2', text: 'err 2', tone: 'danger' },
      { id: 'd3', text: 'err 3', tone: 'danger' },
      { id: 'd4', text: 'err 4', tone: 'danger' },
      { id: 'd5', text: 'err 5', tone: 'danger' },
    ];

    const next = enqueueToast(allDanger, { id: 'd6', text: 'err 6', tone: 'danger' });
    expect(next.map((t) => t.id)).toEqual(['d2', 'd3', 'd4', 'd5', 'd6']);
  });
});
