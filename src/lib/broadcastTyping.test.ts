import { describe, expect, it } from 'vitest';
import type { HostRecord, SessionInfo } from '../types';
import { resolveBroadcastTypingPlan } from './broadcastTyping';

function mkSession(id: string, overrides?: Partial<SessionInfo>): SessionInfo {
  return {
    sessionId: id,
    kind: 'ssh',
    state: 'running',
    title: id,
    hostId: null,
    cwd: null,
    shell: null,
    privateMode: false,
    ...overrides,
  } as unknown as SessionInfo;
}

function mkHost(id: string, overrides?: Partial<HostRecord>): HostRecord {
  return {
    id,
    label: id,
    address: '10.0.0.1',
    port: 22,
    tags: [],
    sshConfig: {},
    environment: 'staging',
    protectionMode: 'standard',
    ...overrides,
  } as unknown as HostRecord;
}

describe('resolveBroadcastTypingPlan', () => {
  it('excludes strict_readonly hosts and mismatched private panes instead of failing the batch', () => {
    const panes = [
      { id: 'p1', sessionId: 's1' },
      { id: 'p2', sessionId: 's2' },
      { id: 'p3', sessionId: 's3' },
      { id: 'p4', sessionId: 's4' },
    ];
    const sessions: Record<string, SessionInfo> = {
      s1: mkSession('s1', { hostId: 'h-ok' }),
      s2: mkSession('s2', { hostId: 'h-prod' }),
      s3: mkSession('s3', { hostId: 'h-ro' }),
      s4: mkSession('s4', { hostId: 'h-ok', privateMode: true }),
    };
    const hosts = [
      mkHost('h-ok', { environment: 'dev', protectionMode: 'standard' }),
      mkHost('h-prod', { environment: null, effectiveEnvironment: 'prod', protectionMode: 'guarded' }),
      mkHost('h-ro', { environment: 'prod', protectionMode: null, effectiveProtectionMode: 'strict_readonly' }),
    ];

    const plan = resolveBroadcastTypingPlan({
      panes,
      sourcePaneId: 'p1',
      mode: 'all',
      sessions,
      hosts,
    });

    expect(plan.liveTargetSessionIds).toEqual(['s1', 's2']);
    expect(plan.skippedReadonlyCount).toBe(1);
    expect(plan.skippedPrivateCount).toBe(1);
    expect(plan.hasProdTarget).toBe(true);
  });

  it('respects selectedPaneIds when mode is selected', () => {
    const panes = [
      { id: 'p1', sessionId: 's1' },
      { id: 'p2', sessionId: 's2' },
      { id: 'p3', sessionId: 's3' },
    ];
    const sessions = {
      s1: mkSession('s1'),
      s2: mkSession('s2'),
      s3: mkSession('s3'),
    };
    const plan = resolveBroadcastTypingPlan({
      panes,
      sourcePaneId: 'p1',
      mode: 'selected',
      selectedPaneIds: ['p1', 'p3'],
      sessions,
      hosts: [],
    });
    expect(plan.liveTargetSessionIds).toEqual(['s1', 's3']);
    expect(plan.skippedReadonlyCount).toBe(0);
    expect(plan.skippedPrivateCount).toBe(0);
  });
});
