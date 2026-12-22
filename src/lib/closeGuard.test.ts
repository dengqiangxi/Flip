import { describe, expect, it } from 'vitest';
import type { HostRecord, SessionInfo, TabState } from '../types';
import {
  closeTargetKey,
  collectProtectedSessionsForPane,
  collectProtectedSessionsForTabs,
  formatProtectedSessionLine,
  isArmedCloseMatch,
  isArmedCloseTargetAlive,
  resolveCloseShortcutPane,
  shouldGuardBulkClose,
  shouldGuardPaneClose,
  shouldGuardTabClose,
  type ArmedCloseState,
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
    privateMode: false,
    createdAt: '2026-05-14T09:41:08Z',
    ...overrides,
  } as SessionInfo;
}

function makeTab(overrides: Partial<TabState>): TabState {
  return {
    id: 'tab-1',
    title: 'local-zsh',
    root: { kind: 'pane', id: 'pane-1', sessionId: 'sess-1', title: 'local-zsh' },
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

describe('closeGuard helpers', () => {
  it('guards active SSH tabs when confirmOnClose is enabled', () => {
    const sshTab = makeTab({ id: 'tab-ssh', title: 'staging-db-02' });
    const sessions = {
      'sess-1': makeSession({ sessionId: 'sess-1', kind: 'ssh', state: 'running' }),
    };
    expect(shouldGuardTabClose(sshTab, sessions, true)).toBe(true);
    expect(shouldGuardTabClose(sshTab, sessions, false)).toBe(false);
  });

  it('does not guard exited SSH or normal local tabs', () => {
    const tab = makeTab({ id: 'tab-1' });
    const exitedSsh = {
      'sess-1': makeSession({ sessionId: 'sess-1', kind: 'ssh', state: 'exited' }),
    };
    const localRunning = {
      'sess-1': makeSession({ sessionId: 'sess-1', kind: 'local', state: 'running' }),
    };
    expect(shouldGuardTabClose(tab, exitedSsh, true)).toBe(false);
    expect(shouldGuardTabClose(tab, localRunning, true)).toBe(false);
  });

  it('guards active prod-tagged tabs and panes', () => {
    const prodTab = makeTab({ id: 'tab-prod', envTag: 'prod' });
    const sessions = {
      'sess-1': makeSession({ sessionId: 'sess-1', kind: 'local', state: 'running' }),
    };
    expect(shouldGuardTabClose(prodTab, sessions, true)).toBe(true);
    expect(shouldGuardPaneClose(prodTab, 'pane-1', sessions, true)).toBe(true);
  });

  it('ignores pinned tabs during bulk close guard checks', () => {
    const pinnedProd = makeTab({ id: 'tab-pinned', pinned: true, envTag: 'prod' });
    const localTab = makeTab({
      id: 'tab-local',
      root: { kind: 'pane', id: 'pane-2', sessionId: 'sess-2', title: 'local' },
      activePaneId: 'pane-2',
    });
    const sessions = {
      'sess-1': makeSession({ sessionId: 'sess-1', kind: 'ssh', state: 'running' }),
      'sess-2': makeSession({ sessionId: 'sess-2', kind: 'local', state: 'running' }),
    };
    expect(shouldGuardBulkClose([pinnedProd, localTab], sessions, true)).toBe(false);
  });

  it('matches armed close state and rejects stale or expired IDs', () => {
    const tab = makeTab({ id: 'tab-1' });
    const armed: ArmedCloseState = {
      kind: 'pane',
      targetKey: 'sess-1',
      tabId: 'tab-1',
      paneId: 'pane-1',
      message: 'Close pane “local-zsh”?',
      expiresAt: 10_000,
    };
    expect(isArmedCloseMatch(armed, [tab], 'pane', 'tab-1', 'pane-1', 9_000)).toBe(true);
    expect(isArmedCloseMatch(armed, [tab], 'pane', 'tab-1', 'pane-1', 10_000)).toBe(false);
    expect(isArmedCloseMatch(armed, [tab], 'pane', 'tab-1', 'pane-other', 9_000)).toBe(false);
    expect(isArmedCloseTargetAlive(armed, [tab])).toBe(true);
    expect(isArmedCloseTargetAlive(armed, [])).toBe(false);
    expect(isArmedCloseTargetAlive(armed, [{ ...tab, pinned: true }])).toBe(false);
    const reopened = makeTab({
      root: { kind: 'pane', id: 'pane-1', sessionId: 'replacement', title: 'new session' },
    });
    expect(isArmedCloseTargetAlive(armed, [reopened])).toBe(false);
  });

  it('only routes the close shortcut to the exact pending pane, never a different session', () => {
    const tab = makeTab({});
    const background = makeTab({
      id: 'remote',
      root: { kind: 'pane', id: 'pane-2', sessionId: 'ssh', title: 'SSH' },
      activePaneId: 'pane-2',
    });
    const tabs = [tab, background];
    const armed: ArmedCloseState = {
      kind: 'tab', tabId: background.id, targetKey: closeTargetKey(tabs, 'tab', background.id),
      expiresAt: Date.now() + 4000, message: 'Close tab',
    };
    expect(resolveCloseShortcutPane(tabs, tab.id, armed)).toBeNull();
    expect(resolveCloseShortcutPane(tabs, background.id, armed)).toBeNull();
    const bulk = { ...armed, kind: 'close_right' as const, tabId: tab.id };
    expect(resolveCloseShortcutPane(tabs, tab.id, bulk)).toBeNull();
    const pane = { ...armed, kind: 'pane' as const, paneId: 'pane-2', targetKey: 'ssh' };
    expect(resolveCloseShortcutPane(tabs, tab.id, pane)).toBeNull();
    expect(resolveCloseShortcutPane(tabs, background.id, pane)).toBe('pane-2');
    expect(resolveCloseShortcutPane(tabs, background.id, pane, true)).toBeNull();
    expect(resolveCloseShortcutPane(tabs, background.id, { ...pane, targetKey: 'old' })).toBeNull();
    expect(resolveCloseShortcutPane(tabs, tab.id, null, true)).toBeNull();
    expect(resolveCloseShortcutPane(tabs, tab.id, null)).toBe('pane-1');
  });

  it('does not close newly added sessions under an old bulk confirmation', () => {
    const tabs = [makeTab({}), makeTab({ id: 'right' })];
    const armed: ArmedCloseState = {
      kind: 'close_right',
      targetKey: closeTargetKey(tabs, 'close_right', 'tab-1'),
      tabId: 'tab-1',
      expiresAt: 10_000,
      message: 'Close tabs to the right',
    };
    expect(isArmedCloseTargetAlive(armed, tabs)).toBe(true);
    expect(isArmedCloseTargetAlive(armed, [...tabs, makeTab({ id: 'new' })])).toBe(false);
  });
});
