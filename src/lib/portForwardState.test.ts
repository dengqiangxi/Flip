import { describe, expect, it } from 'vitest';
import type { PortForwardState } from '../types';
import { arePortForwardStatesEqual, mergePortForwardStates } from './portForwardState';

function makeState(overrides: Partial<PortForwardState> = {}): PortForwardState {
  return {
    ruleId: 'rule-1',
    hostId: 'host-1',
    ruleType: 'local',
    bindAddress: '127.0.0.1',
    boundPort: 8080,
    targetHost: '127.0.0.1',
    targetPort: 5432,
    status: 'running',
    nonLoopbackWarning: false,
    activeConnections: 1,
    bytesTx: 128,
    bytesRx: 256,
    error: null,
    ...overrides,
  };
}

describe('mergePortForwardStates', () => {
  it('returns the exact same reference when list is empty', () => {
    const prev: Record<string, PortForwardState> = {
      'rule-1': makeState(),
    };
    expect(mergePortForwardStates(prev, [])).toBe(prev);

    const emptyPrev: Record<string, PortForwardState> = {};
    expect(mergePortForwardStates(emptyPrev, [])).toBe(emptyPrev);
  });

  it('returns the exact same reference when every field matches the existing snapshot', () => {
    const prev: Record<string, PortForwardState> = {
      'rule-1': makeState(),
      'rule-2': makeState({ ruleId: 'rule-2', boundPort: null, status: 'stopped', activeConnections: 0 }),
    };

    const incoming = [
      makeState(),
      makeState({ ruleId: 'rule-2', boundPort: null, status: 'stopped', activeConnections: 0 }),
    ];

    expect(mergePortForwardStates(prev, incoming)).toBe(prev);
  });

  it('adds new rules while preserving untouched existing entries', () => {
    const existing = makeState({ ruleId: 'rule-1' });
    const prev: Record<string, PortForwardState> = { 'rule-1': existing };
    const added = makeState({ ruleId: 'rule-2', boundPort: 9090 });

    const next = mergePortForwardStates(prev, [added]);

    expect(next).not.toBe(prev);
    expect(next['rule-1']).toBe(existing);
    expect(next['rule-2']).toEqual(added);
  });

  it('updates when any PortForwardState field changes', () => {
    const fieldMutations: Array<[keyof PortForwardState, Partial<PortForwardState>]> = [
      ['hostId', { hostId: 'host-2' }],
      ['ruleType', { ruleType: 'dynamic' }],
      ['bindAddress', { bindAddress: '0.0.0.0' }],
      ['boundPort', { boundPort: 9000 }],
      ['targetHost', { targetHost: '10.0.0.5' }],
      ['targetPort', { targetPort: 3306 }],
      ['status', { status: 'error' }],
      ['nonLoopbackWarning', { nonLoopbackWarning: true }],
      ['activeConnections', { activeConnections: 3 }],
      ['bytesTx', { bytesTx: 2048 }],
      ['bytesRx', { bytesRx: 4096 }],
      ['error', { error: 'connection refused' }],
    ];

    for (const [field, patch] of fieldMutations) {
      const prev: Record<string, PortForwardState> = {
        'rule-1': makeState(),
      };
      const updated = makeState(patch);
      expect(arePortForwardStatesEqual(prev['rule-1'], updated), `expected ${field} diff`).toBe(false);

      const next = mergePortForwardStates(prev, [updated]);
      expect(next, `expected new map when ${field} changes`).not.toBe(prev);
      expect(next['rule-1']).toEqual(updated);
    }
  });
});
