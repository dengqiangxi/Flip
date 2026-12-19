import { describe, expect, it } from 'vitest';
import {
  buildBalancedSplitTree,
  buildSplitRecordingLayout,
  collectPanes,
  cyclePaneId,
  findAdjacentPaneId,
  findPane,
  parseWorkspaceLayout,
  removePane,
  serializeWorkspaceLayout,
  splitPane,
  updateSplitRatio,
} from './workspace';
import type { PaneNode, SessionInfo, SplitNode, TabState } from '../types';

function makePane(id: string, sessionId: string, title = id): PaneNode {
  return { kind: 'pane', id, sessionId, title };
}

function makeSession(overrides: Partial<SessionInfo> & { sessionId: string }): SessionInfo {
  return {
    kind: 'local',
    title: 'zsh',
    shell: '/bin/zsh',
    cwd: '/tmp',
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
    rows: 34,
    pid: 1234,
    shellIntegrationStatus: 'active',
    recordingLogId: null,
    createdAt: '2026-12-19T00:00:00Z',
    ...overrides,
  };
}

describe('workspace split-tree operations', () => {
  it('splits, updates clamped ratios, navigates spatially, and removes panes cleanly', () => {
    const p1 = makePane('p1', 's1');
    const p2 = makePane('p2', 's2');
    const p3 = makePane('p3', 's3');

    const root1 = splitPane(p1, 'p1', 'horizontal', p2);
    expect(root1.kind).toBe('split');
    expect(collectPanes(root1).map((p) => p.id)).toEqual(['p1', 'p2']);

    const root2 = splitPane(root1, 'p2', 'vertical', p3);
    expect(collectPanes(root2).map((p) => p.id)).toEqual(['p1', 'p2', 'p3']);
    expect(findPane(root2, 'p3')?.sessionId).toBe('s3');

    // Spatial adjacency
    expect(findAdjacentPaneId(root2, 'p1', 'right')).toBe('p2');
    expect(findAdjacentPaneId(root2, 'p2', 'down')).toBe('p3');
    expect(findAdjacentPaneId(root2, 'p3', 'up')).toBe('p2');
    expect(findAdjacentPaneId(root2, 'p2', 'left')).toBe('p1');

    // Cycle wraps around
    expect(cyclePaneId(root2, 'p3', 1)).toBe('p1');
    expect(cyclePaneId(root2, 'p1', -1)).toBe('p3');

    // Ratio clamping [0.15, 0.85]
    if (root2.kind === 'split') {
      const clampedHigh = updateSplitRatio(root2, root2.id, 0.99);
      const clampedLow = updateSplitRatio(root2, root2.id, 0.01);
      expect(clampedHigh.kind === 'split' ? clampedHigh.ratio : 0).toBe(0.85);
      expect(clampedLow.kind === 'split' ? clampedLow.ratio : 0).toBe(0.15);
    }

    // Remove p2 collapses inner split cleanly to p3
    const afterRemove = removePane(root2, 'p2');
    expect(afterRemove).not.toBeNull();
    expect(collectPanes(afterRemove!).map((p) => p.id)).toEqual(['p1', 'p3']);
  });

  it('builds balanced split trees for cluster views', () => {
    const panes = [makePane('a', 'sa'), makePane('b', 'sb'), makePane('c', 'sc'), makePane('d', 'sd')];
    const tree = buildBalancedSplitTree(panes);
    expect(tree).not.toBeNull();
    expect(collectPanes(tree!).map((p) => p.id)).toEqual(['a', 'b', 'c', 'd']);
  });

  it('persists and restores SSH, Mosh, and local session bindings accurately', () => {
    const root: SplitNode = {
      kind: 'split',
      id: 'sp-1',
      direction: 'horizontal',
      ratio: 0.5,
      first: makePane('p-ssh', 'sess-ssh', 'prod-web'),
      second: makePane('p-local', 'sess-local', 'zsh'),
    };
    const tabs: TabState[] = [
      {
        id: 'tab-1',
        title: 'prod-web',
        customTitle: 'Cluster Ops',
        envTag: 'prod',
        pinned: true,
        root,
        activePaneId: 'p-ssh',
      },
    ];
    const sessions: Record<string, SessionInfo> = {
      'sess-ssh': makeSession({
        sessionId: 'sess-ssh',
        kind: 'ssh',
        hostId: 'host-prod-1',
        title: 'prod-web',
      }),
      'sess-local': makeSession({
        sessionId: 'sess-local',
        kind: 'local',
        cwd: '/Users/dev/project',
      }),
    };

    const json = serializeWorkspaceLayout(tabs, 'tab-1', sessions);
    const parsed = parseWorkspaceLayout(json);
    expect(parsed).not.toBeNull();
    expect(parsed?.activeTabIndex).toBe(0);
    expect(parsed?.tabs[0].customTitle).toBe('Cluster Ops');
    expect(parsed?.tabs[0].envTag).toBe('prod');
    expect(parsed?.tabs[0].pinned).toBe(true);
    expect(parsed?.tabs[0].root.kind).toBe('split');
    if (parsed?.tabs[0].root.kind === 'split') {
      const left = parsed.tabs[0].root.first;
      const right = parsed.tabs[0].root.second;
      expect(left?.kind === 'pane' && left.hostId).toBe('host-prod-1');
      expect(right?.kind === 'pane' && right.cwd).toBe('/Users/dev/project');
    }
  });

  it('prunes unrecorded panes cleanly in split recording layout', () => {
    const root: SplitNode = {
      kind: 'split',
      id: 'sp-rec',
      direction: 'horizontal',
      ratio: 0.5,
      first: makePane('p1', 's1', 'web-1'),
      second: makePane('p2', 's2', 'web-2'),
    };
    const res = buildSplitRecordingLayout(
      root,
      {
        s1: { recordingLogId: 'log-1', title: 'web-1' },
        s2: { recordingLogId: null, title: 'web-2' },
      },
    );
    expect(res).toEqual({
      layout: { kind: 'pane', logId: 'log-1', title: 'web-1' },
      logIds: ['log-1'],
    });
  });

  it('excludes private sessions from serialized workspace layout and omits pure-private tabs', () => {
    const mixedRoot: SplitNode = {
      kind: 'split',
      id: 'sp-mix',
      direction: 'horizontal',
      ratio: 0.5,
      first: makePane('p-norm', 's-norm', 'web-01'),
      second: makePane('p-priv', 's-priv', 'secret-shell'),
    };
    const tabs: TabState[] = [
      {
        id: 'tab-mixed',
        title: 'Mixed',
        root: mixedRoot,
        activePaneId: 'p-priv',
      },
      {
        id: 'tab-pure-private',
        title: 'Incognito',
        root: makePane('p-only-priv', 's-priv-2', 'incognito'),
        activePaneId: 'p-only-priv',
      },
    ];
    const sessions: Record<string, SessionInfo> = {
      's-norm': makeSession({
        sessionId: 's-norm',
        kind: 'ssh',
        hostId: 'host-1',
        title: 'web-01',
        privateMode: false,
      }),
      's-priv': makeSession({
        sessionId: 's-priv',
        kind: 'local',
        cwd: '/secret/dir',
        title: 'secret-shell',
        privateMode: true,
      }),
      's-priv-2': makeSession({
        sessionId: 's-priv-2',
        kind: 'ssh',
        hostId: 'host-secret',
        title: 'incognito',
        privateMode: true,
      }),
    };

    const json = serializeWorkspaceLayout(tabs, 'tab-pure-private', sessions);
    const parsed = parseWorkspaceLayout(json);
    expect(parsed).not.toBeNull();
    expect(parsed?.tabs).toHaveLength(1);
    expect(parsed?.tabs[0].root).toEqual({
      kind: 'pane',
      hostId: 'host-1',
      useMosh: false,
    });
    expect(json).not.toContain('/secret/dir');
    expect(json).not.toContain('host-secret');
  });

  it('excludes private panes from split recording layout', () => {
    const root: SplitNode = {
      kind: 'split',
      id: 'sp-rec-priv',
      direction: 'horizontal',
      ratio: 0.5,
      first: makePane('p1', 's1', 'web-1'),
      second: makePane('p2', 's2', 'priv-2'),
    };
    const res = buildSplitRecordingLayout(root, {
      s1: { recordingLogId: 'log-1', title: 'web-1', privateMode: false },
      s2: { recordingLogId: 'log-2', title: 'priv-2', privateMode: true },
    });
    expect(res).toEqual({
      layout: { kind: 'pane', logId: 'log-1', title: 'web-1' },
      logIds: ['log-1'],
    });
  });
});
