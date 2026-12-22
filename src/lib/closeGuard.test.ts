import { describe, expect, it } from 'vitest';
import type { HostRecord, SessionInfo, TabState } from '../types';
import {
  collectProtectedSessionsForPane,
  collectProtectedSessionsForTabs,
  formatProtectedSessionLine,
} from './closeGuard';

function makeSession(overrides: Partial<SessionInfo>): SessionInfo {
  return {
    sessionId: 'sess-1',
    kind: 'local',
    title: 'local-zsh',
    shell: '/bin/zsh',
    cwd: '/home/ops',
    hostId: null,
    state: 'running',
    connectionStage: null,
    exitCode: null,
    error: null,
    errorPayload: null,
    negotiatedKex: null,
    autoReconnect: false,
    reconnectAttempt: 0,
    cols: 120,
    rows: 30,
    pid: 1234,
    shellIntegrationStatus: 'active',
    recordingLogId: null,
    createdAt: '2026-01-01T00:00:00Z',
    ...overrides,
  };
}

function makeTab(overrides: Partial<TabState>): TabState {
  return {
    id: 'tab-1',
    title: 'staging-db-02',
    root: { kind: 'pane', id: 'pane-1', sessionId: 'sess-1', title: 'staging-db-02' },
    activePaneId: 'pane-1',
    ...overrides,
  };
}

describe('closeGuard', () => {
  it('ignores non-prod local running sessions when tab is not pinned', () => {
    const tab = makeTab({ title: 'local-zsh', envTag: 'local' });
    const sessions = { 'sess-1': makeSession({ kind: 'local', state: 'running' }) };
    expect(collectProtectedSessionsForTabs([tab], sessions, [])).toEqual([]);
  });

  it('flags active SSH sessions and formats clear modal lines', () => {
    const tab = makeTab({ title: 'staging-db-02', envTag: 'staging' });
    const sessions = {
      'sess-1': makeSession({
        kind: 'ssh',
        title: 'staging-db-02',
        state: 'running',
        connectionStage: 'connected',
      }),
    };
    const items = collectProtectedSessionsForTabs([tab], sessions, []);
    expect(items).toHaveLength(1);
    expect(formatProtectedSessionLine(items[0])).toBe(
      'Active SSH session: staging-db-02 (connected)',
    );
  });

  it('ignores already exited SSH sessions', () => {
    const tab = makeTab({ title: 'staging-db-02', envTag: 'staging' });
    const sessions = {
      'sess-1': makeSession({
        kind: 'ssh',
        title: 'staging-db-02',
        state: 'exited',
      }),
    };
    expect(collectProtectedSessionsForTabs([tab], sessions, [])).toEqual([]);
  });

  it('flags prod tabs and pinned tabs', () => {
    const tab = makeTab({ title: 'prod-api-01', envTag: 'prod', pinned: true });
    const sessions = {
      'sess-1': makeSession({
        kind: 'ssh',
        title: 'prod-api-01',
        state: 'running',
        connectionStage: 'connected',
      }),
    };
    const items = collectProtectedSessionsForPane(tab, 'pane-1', sessions, [] as HostRecord[]);
    expect(items).toHaveLength(1);
    expect(items[0].isProd).toBe(true);
    expect(items[0].isPinnedTab).toBe(true);
    expect(formatProtectedSessionLine(items[0])).toContain('[PROD · PINNED]');
  });

  it('checks only the targeted pane in a split tab', () => {
    const tab = makeTab({
      title: 'split-tab',
      root: {
        kind: 'split',
        id: 'split-1',
        direction: 'horizontal',
        ratio: 0.5,
        first: { kind: 'pane', id: 'pane-1', sessionId: 'sess-local', title: 'zsh' },
        second: { kind: 'pane', id: 'pane-2', sessionId: 'sess-ssh', title: 'prod-web-01' },
      },
      activePaneId: 'pane-1',
    });
    const sessions = {
      'sess-local': makeSession({ sessionId: 'sess-local', kind: 'local', title: 'zsh' }),
      'sess-ssh': makeSession({
        sessionId: 'sess-ssh',
        kind: 'ssh',
        title: 'prod-web-01',
        connectionStage: 'connected',
      }),
    };
    expect(collectProtectedSessionsForPane(tab, 'pane-1', sessions, [])).toEqual([]);
    const sshHits = collectProtectedSessionsForPane(tab, 'pane-2', sessions, []);
    expect(sshHits).toHaveLength(1);
    expect(sshHits[0].label).toBe('prod-web-01');
  });
});
