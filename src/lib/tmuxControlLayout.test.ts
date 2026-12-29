import { describe, expect, it } from 'vitest';
import type { TabState, TmuxCcSessionState, TmuxLayoutNode } from '../types';
import {
  findTmuxPaneIdForNode,
  makeTmuxCcPaneNodeId,
  makeTmuxCcTabId,
  reconcileTmuxCcTabs,
  tmuxLayoutToSplitNode,
} from './tmuxControlLayout';
import {
  parseWorkspaceLayout,
  serializeLiveWindowLayout,
  serializeWorkspaceLayout,
} from '../state/workspace';

function makeLocalTab(id: string): TabState {
  return {
    id,
    title: 'Local',
    root: { kind: 'pane', id: `${id}-p0`, sessionId: `${id}-s0`, title: 'Local' },
    activePaneId: `${id}-p0`,
  };
}

describe('tmuxControlLayout', () => {
  it('converts 3-way horizontal tmux split into proportional binary SplitNodes', () => {
    const layout: TmuxLayoutNode = {
      kind: 'split',
      orientation: 'horizontal',
      width: 120,
      height: 40,
      x: 0,
      y: 0,
      children: [
        { kind: 'pane', paneId: '%0', width: 40, height: 40, x: 0, y: 0 },
        { kind: 'pane', paneId: '%1', width: 40, height: 40, x: 41, y: 0 },
        { kind: 'pane', paneId: '%2', width: 40, height: 40, x: 82, y: 0 },
      ],
    };

    const split = tmuxLayoutToSplitNode(
      layout,
      'cc-1',
      { '%0': 'sid-0', '%1': 'sid-1', '%2': 'sid-2' },
      'prod-app',
      'ops',
    );
    expect(split).not.toBeNull();
    expect(split?.kind).toBe('split');
    if (split?.kind !== 'split') return;

    expect(split.direction).toBe('horizontal');
    expect(split.ratio).toBeCloseTo(1 / 3, 2);
    expect(split.first.kind).toBe('pane');
    if (split.first.kind === 'pane') {
      expect(split.first.sessionId).toBe('sid-0');
      expect(findTmuxPaneIdForNode(split.first, 'cc-1')).toBe('%0');
    }

    expect(split.second.kind).toBe('split');
    if (split.second.kind === 'split') {
      expect(split.second.ratio).toBeCloseTo(0.5, 2);
      expect(split.second.first.kind === 'pane' && split.second.first.sessionId).toBe('sid-1');
      expect(split.second.second.kind === 'pane' && split.second.second.sessionId).toBe('sid-2');
    }
  });

  it('reconciles initial attach, live split update, pane removal, and detach exit with removedSessionIds', () => {
    const localTab = makeLocalTab('local-1');

    const state1: TmuxCcSessionState = {
      ccId: 'cc-42',
      hostId: 'h-prod',
      hostLabel: 'prod-web',
      tmuxSessionId: '$0',
      tmuxSessionName: 'deploy',
      readOnly: false,
      privateMode: false,
      connected: true,
      windows: [
        {
          windowId: '@1',
          name: 'shell',
          active: true,
          activePaneId: '%0',
          layout: { kind: 'pane', paneId: '%0', width: 120, height: 34, x: 0, y: 0 },
          paneSessions: { '%0': 'sess-p0' },
        },
      ],
    };

    const r1 = reconcileTmuxCcTabs([localTab], state1, 'state', 'prod');
    expect(r1.nextTabs).toHaveLength(2);
    expect(r1.activateTabId).toBe(makeTmuxCcTabId('cc-42', '@1'));
    expect(r1.removedSessionIds).toEqual([]);
    expect(r1.nextTabs[1].envTag).toBe('prod');
    expect(r1.nextTabs[1].tmuxCc).toEqual({
      ccId: 'cc-42',
      windowId: '@1',
      hostId: 'h-prod',
      sessionName: 'deploy',
      readOnly: false,
    });

    // Remote split adds %1 and renames window to logs while keeping %0 active
    const state2: TmuxCcSessionState = {
      ...state1,
      windows: [
        {
          windowId: '@1',
          name: 'logs',
          active: true,
          activePaneId: '%1',
          layout: {
            kind: 'split',
            orientation: 'vertical',
            width: 120,
            height: 34,
            x: 0,
            y: 0,
            children: [
              { kind: 'pane', paneId: '%0', width: 120, height: 17, x: 0, y: 0 },
              { kind: 'pane', paneId: '%1', width: 120, height: 16, x: 0, y: 18 },
            ],
          },
          paneSessions: { '%0': 'sess-p0', '%1': 'sess-p1' },
        },
      ],
    };

    const r2 = reconcileTmuxCcTabs(r1.nextTabs, state2, 'state', 'prod');
    expect(r2.nextTabs).toHaveLength(2);
    expect(r2.activateTabId).toBeUndefined();
    expect(r2.removedSessionIds).toEqual([]);
    expect(r2.nextTabs[1].title).toBe('prod-web · logs');
    expect(r2.nextTabs[1].root.kind).toBe('split');
    expect(r2.nextTabs[1].activePaneId).toBe(makeTmuxCcPaneNodeId('cc-42', '%0'));

    // Killing pane %1 reports sess-p1 in removedSessionIds so ring buffer can be released
    const r2b = reconcileTmuxCcTabs(r2.nextTabs, state1, 'state', 'prod');
    expect(r2b.removedSessionIds).toEqual(['sess-p1']);
    expect(r2b.removedTabIds).toEqual([]);

    // Exit removes only cc-42 tabs and reports remaining virtual sessions for cleanup
    const r3 = reconcileTmuxCcTabs(r2.nextTabs, { ...state2, connected: false, windows: [] }, 'exit');
    expect(r3.nextTabs).toEqual([localTab]);
    expect(r3.removedTabIds).toEqual([makeTmuxCcTabId('cc-42', '@1')]);
    expect(r3.removedSessionIds.sort()).toEqual(['sess-p0', 'sess-p1']);
  });

  it('deduplicates multi-window tmux -CC tabs in workspace serialization and excludes them from live layout', () => {
    const localTab = makeLocalTab('local-1');
    const state: TmuxCcSessionState = {
      ccId: 'cc-multi',
      hostId: 'h-prod',
      hostLabel: 'prod-web',
      tmuxSessionId: '$0',
      tmuxSessionName: 'ops',
      readOnly: false,
      privateMode: false,
      connected: true,
      windows: [
        {
          windowId: '@1',
          name: 'app',
          active: false,
          activePaneId: '%0',
          layout: {
            kind: 'split',
            orientation: 'horizontal',
            width: 120,
            height: 34,
            x: 0,
            y: 0,
            children: [
              { kind: 'pane', paneId: '%0', width: 60, height: 34, x: 0, y: 0 },
              { kind: 'pane', paneId: '%1', width: 59, height: 34, x: 61, y: 0 },
            ],
          },
          paneSessions: { '%0': 'sid-0', '%1': 'sid-1' },
        },
        {
          windowId: '@2',
          name: 'db',
          active: true,
          activePaneId: '%2',
          layout: { kind: 'pane', paneId: '%2', width: 120, height: 34, x: 0, y: 0 },
          paneSessions: { '%2': 'sid-2' },
        },
      ],
    };
    const { nextTabs } = reconcileTmuxCcTabs([localTab], state, 'state', 'prod');
    expect(nextTabs).toHaveLength(3);

    const sessions = {
      'local-1-s0': { kind: 'local', hostId: null, title: 'Local' },
      'sid-0': {
        kind: 'ssh',
        hostId: 'h-prod',
        title: 'prod-web',
        tmuxBinding: {
          sessionName: 'ops',
          sessionId: '$0',
          readOnly: false,
          postExitState: 'active' as const,
          controlMode: true,
          controlClientId: 'cc-multi',
        },
      },
      'sid-1': {
        kind: 'ssh',
        hostId: 'h-prod',
        title: 'prod-web',
        tmuxBinding: {
          sessionName: 'ops',
          sessionId: '$0',
          readOnly: false,
          postExitState: 'active' as const,
          controlMode: true,
          controlClientId: 'cc-multi',
        },
      },
      'sid-2': {
        kind: 'ssh',
        hostId: 'h-prod',
        title: 'prod-web',
        tmuxBinding: {
          sessionName: 'ops',
          sessionId: '$0',
          readOnly: false,
          postExitState: 'active' as const,
          controlMode: true,
          controlClientId: 'cc-multi',
        },
      },
    };

    const persisted = parseWorkspaceLayout(
      serializeWorkspaceLayout(nextTabs, makeTmuxCcTabId('cc-multi', '@2'), sessions),
    );
    expect(persisted?.tabs).toHaveLength(2); // localTab + 1 deduplicated tmuxRestore pane
    expect(persisted?.activeTabIndex).toBe(1);
    expect(persisted?.tabs[1].root.kind).toBe('pane');
    expect(persisted?.tabs[1].root.tmuxRestore?.sessionName).toBe('ops');

    // Private -CC tabs must never be persisted to disk
    const privSessions = {
      ...sessions,
      'sid-0': { ...sessions['sid-0'], privateMode: true },
      'sid-1': { ...sessions['sid-1'], privateMode: true },
      'sid-2': { ...sessions['sid-2'], privateMode: true },
    };
    const privPersisted = parseWorkspaceLayout(
      serializeWorkspaceLayout(nextTabs, localTab.id, privSessions),
    );
    expect(privPersisted?.tabs).toHaveLength(1);

    // Live window layout excludes tmuxCc tabs (hydrated authoritatively from tmuxCcList on reload)
    const liveDoc = JSON.parse(
      serializeLiveWindowLayout(nextTabs, makeTmuxCcTabId('cc-multi', '@2')),
    ) as { activeTabId: string; tabs: Array<{ id: string }> };
    expect(liveDoc.tabs.map((tb) => tb.id)).toEqual(['local-1']);
    expect(liveDoc.activeTabId).toBe('local-1');
  });
});
