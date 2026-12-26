import { describe, expect, it, vi } from 'vitest';
import {
  buildBalancedSplitTree,
  buildSplitRecordingLayout,
  collectPanes,
  cyclePaneId,
  equalizeSplits,
  findAdjacentPaneId,
  findPane,
  movePaneInSplit,
  parseWorkspaceLayout,
  persistWorkspaceSnapshot,
  recoverLiveWindowLayout,
  removePane,
  rotateSplitDirections,
  serializeLiveWindowLayout,
  serializeWorkspaceLayout,
  splitPane,
  updateSplitRatio,
  type WorkspaceSaveTracker,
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

  it('recovers live multi-tab split trees, collapses dead branches, and appends orphan sessions with zero loss', () => {
    const nested: SplitNode = {
      kind: 'split',
      id: 'sp-outer',
      direction: 'horizontal',
      ratio: 0.62,
      first: makePane('p1', 's1', 'web-01'),
      second: {
        kind: 'split',
        id: 'sp-inner',
        direction: 'vertical',
        ratio: 0.35,
        first: makePane('p2', 's2', 'web-02'),
        second: makePane('p3', 's3', 'web-03'),
      },
    };
    const tabs: TabState[] = [
      {
        id: 'tab-cluster',
        title: 'Cluster',
        customTitle: 'PROD Web',
        envTag: 'prod',
        pinned: true,
        mcpGroupPath: 'prod/web',
        root: nested,
        activePaneId: 'p2',
      },
      {
        id: 'tab-secondary',
        title: 'Logs',
        root: {
          kind: 'split',
          id: 'sp-logs',
          direction: 'horizontal',
          ratio: 0.5,
          first: makePane('p4', 's4', 'log-a'),
          second: makePane('p5', 's5', 'log-b'),
        },
        activePaneId: 'p5',
      },
    ];

    const json = serializeLiveWindowLayout(tabs, 'tab-secondary', {
      'tab-cluster': 'p2',
      'tab-secondary': 'p5',
    });

    // Simulate reload: s3 exited, s5 moved to another window, s6 is a new orphan session on this window
    const liveSessions: SessionInfo[] = [
      makeSession({ sessionId: 's1', title: 'web-01', ownerWindow: 'main' }),
      makeSession({ sessionId: 's2', title: 'web-02', ownerWindow: 'main' }),
      makeSession({ sessionId: 's4', title: 'log-a', ownerWindow: 'main' }),
      makeSession({ sessionId: 's6', title: 'orphan-shell', ownerWindow: 'main' }),
    ];

    const rec = recoverLiveWindowLayout(json, liveSessions);
    expect(rec.recoveredFromLayout).toBe(true);
    expect(rec.activeTabId).toBe('tab-secondary');
    expect(rec.tabs).toHaveLength(3);

    // Tab 1: inner split [s2 | s3(dead)] collapsed to p2, outer split [p1 | p2] kept ratio 0.62 & zoom p2
    expect(rec.tabs[0].customTitle).toBe('PROD Web');
    expect(rec.tabs[0].envTag).toBe('prod');
    expect(rec.tabs[0].pinned).toBe(true);
    expect(rec.tabs[0].mcpGroupPath).toBe('prod/web');
    expect(rec.tabs[0].activePaneId).toBe('p2');
    expect(rec.zoomedPaneByTab['tab-cluster']).toBe('p2');
    expect(rec.tabs[0].root.kind).toBe('split');
    if (rec.tabs[0].root.kind === 'split') {
      expect(rec.tabs[0].root.ratio).toBeCloseTo(0.62, 3);
      expect(rec.tabs[0].root.first.kind === 'pane' && rec.tabs[0].root.first.sessionId).toBe('s1');
      expect(rec.tabs[0].root.second.kind === 'pane' && rec.tabs[0].root.second.sessionId).toBe('s2');
    }

    // Tab 2: s5 detached -> collapsed cleanly to single pane p4, activePaneId repaired to p4, zoom cleared
    expect(rec.tabs[1].root.kind).toBe('pane');
    expect(rec.tabs[1].activePaneId).toBe('p4');
    expect(rec.zoomedPaneByTab['tab-secondary']).toBeUndefined();

    // Tab 3: orphan s6 appended -> zero session loss
    expect(collectPanes(rec.tabs[2].root).map((p) => p.sessionId)).toEqual(['s6']);
  });

  it('gracefully handles corrupt live layout JSON and deduplicates repeated session IDs', () => {
    const live = [
      makeSession({ sessionId: 'sa', title: 'a', ownerWindow: 'win-1' }),
      makeSession({ sessionId: 'sb', title: 'b', ownerWindow: 'win-1' }),
    ];
    const corrupt = recoverLiveWindowLayout('{broken-json', live);
    expect(corrupt.recoveredFromLayout).toBe(false);
    expect(corrupt.tabs).toHaveLength(2);
    expect(corrupt.tabs.flatMap((t) => collectPanes(t.root).map((p) => p.sessionId))).toEqual([
      'sa',
      'sb',
    ]);

    // Duplicate sessionId in snapshot must be deduplicated
    const dupJson = JSON.stringify({
      version: 1,
      activeTabId: 't1',
      tabs: [
        {
          id: 't1',
          title: 'dup',
          activePaneId: 'p1',
          root: {
            kind: 'split',
            id: 'sp',
            direction: 'horizontal',
            ratio: 0.5,
            first: { kind: 'pane', id: 'p1', sessionId: 'sa', title: 'a1' },
            second: { kind: 'pane', id: 'p2', sessionId: 'sa', title: 'a2' },
          },
        },
      ],
    });
    const dedup = recoverLiveWindowLayout(dupJson, live);
    expect(dedup.tabs[0].root.kind).toBe('pane');
    expect(dedup.tabs).toHaveLength(2);
    expect(dedup.tabs.flatMap((t) => collectPanes(t.root).map((p) => p.sessionId))).toEqual([
      'sa',
      'sb',
    ]);
  });

  it('preserves retry state, throttles failure toasts, and suppresses toasts on unload in persistWorkspaceSnapshot', async () => {
    const tracker: WorkspaceSaveTracker = { lastSavedJson: null, lastErrorToastAt: 0 };
    const onError = vi.fn();
    let nowMs = 1_000;
    const json = '{"version":1,"tabs":[]}';

    // 1. First failure leaves lastSavedJson null and emits a warning toast
    const failingSave = vi.fn().mockRejectedValue(new Error('EACCES'));
    const first = await persistWorkspaceSnapshot({
      tracker,
      json,
      saveWorkspace: failingSave,
      onError,
      now: () => nowMs,
      toastCooldownMs: 15_000,
    });
    expect(first).toBe(false);
    expect(tracker.lastSavedJson).toBeNull();
    expect(onError).toHaveBeenCalledTimes(1);

    // 2. Rapid retry with the SAME json is attempted (not deduplicated) and throttles toast
    nowMs += 2_000;
    const second = await persistWorkspaceSnapshot({
      tracker,
      json,
      saveWorkspace: failingSave,
      onError,
      now: () => nowMs,
      toastCooldownMs: 15_000,
    });
    expect(second).toBe(false);
    expect(failingSave).toHaveBeenCalledTimes(2);
    expect(onError).toHaveBeenCalledTimes(1);

    // 3. Failure during beforeunload (suppressToast: true) skips toast even after cooldown
    nowMs += 20_000;
    await persistWorkspaceSnapshot({
      tracker,
      json,
      saveWorkspace: failingSave,
      onError,
      suppressToast: true,
      now: () => nowMs,
      toastCooldownMs: 15_000,
    });
    expect(failingSave).toHaveBeenCalledTimes(3);
    expect(onError).toHaveBeenCalledTimes(1);

    // 4. Failure after cooldown with suppressToast: false fires toast again
    await persistWorkspaceSnapshot({
      tracker,
      json,
      saveWorkspace: failingSave,
      onError,
      now: () => nowMs,
      toastCooldownMs: 15_000,
    });
    expect(onError).toHaveBeenCalledTimes(2);

    // 5. Subsequent retry succeeds -> marks lastSavedJson and deduplicates identical follow-up
    const succeedingSave = vi.fn().mockResolvedValue(undefined);
    const saved = await persistWorkspaceSnapshot({
      tracker,
      json,
      saveWorkspace: succeedingSave,
      onError,
      now: () => nowMs,
    });
    expect(saved).toBe(true);
    expect(tracker.lastSavedJson).toBe(json);

    const deduped = await persistWorkspaceSnapshot({
      tracker,
      json,
      saveWorkspace: succeedingSave,
      onError,
      now: () => nowMs,
    });
    expect(deduped).toBe(false);
    expect(succeedingSave).toHaveBeenCalledTimes(1);
  });
});

it('saves a revert that arrives while a different snapshot is still being written', async () => {
  const tracker: WorkspaceSaveTracker = { lastSavedJson: 'A', lastErrorToastAt: 0 };
  let finish!: () => void;
  const saveWorkspace = vi.fn().mockImplementationOnce(() => new Promise<void>(resolve => { finish = resolve; }));
  const first = persistWorkspaceSnapshot({ tracker, json: 'B', saveWorkspace });
  const revert = persistWorkspaceSnapshot({ tracker, json: 'A', saveWorkspace });
  expect(saveWorkspace).toHaveBeenCalledTimes(1);
  finish();
  await Promise.all([first, revert]);
  expect(saveWorkspace.mock.calls.map(([json]) => json)).toEqual(['B', 'A']);
  expect(tracker.lastSavedJson).toBe('A');
});

it('equalizes ratios, rotates split directions, and moves panes inside a split tree', () => {
  const root: SplitNode = {
    kind: 'split',
    id: 'sp-1',
    direction: 'vertical',
    ratio: 0.72,
    first: makePane('p1', 's1', 'es-1'),
    second: {
      kind: 'split',
      id: 'sp-2',
      direction: 'horizontal',
      ratio: 0.3,
      first: makePane('p2', 's2', 'es-2'),
      second: makePane('p3', 's3', 'es-3'),
    },
  };

  const eq = equalizeSplits(root);
  expect(eq.kind === 'split' && eq.ratio).toBe(0.5);
  expect(eq.kind === 'split' && eq.second.kind === 'split' && eq.second.ratio).toBe(0.5);

  const rot = rotateSplitDirections(root);
  expect(rot.kind === 'split' && rot.direction).toBe('horizontal');
  expect(rot.kind === 'split' && rot.second.kind === 'split' && rot.second.direction).toBe('vertical');

  const moved = movePaneInSplit(root, 'p1', 'p3', 'right');
  expect(collectPanes(moved).map((p) => p.id)).toEqual(['p2', 'p3', 'p1']);
  expect(movePaneInSplit(root, 'p1', 'p1', 'left')).toBe(root);
});
