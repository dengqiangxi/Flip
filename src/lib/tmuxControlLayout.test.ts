import { describe, expect, it } from 'vitest';
import type { TabState, TmuxCcSessionState, TmuxLayoutNode } from '../types';
import {
  findTmuxPaneIdForNode,
  makeTmuxCcPaneNodeId,
  makeTmuxCcTabId,
  reconcileTmuxCcTabs,
  tmuxLayoutToSplitNode,
} from './tmuxControlLayout';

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

  it('reconciles initial attach, live split update, window close, and detach exit without touching local tabs', () => {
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
    expect(r2.nextTabs[1].title).toBe('prod-web · logs');
    expect(r2.nextTabs[1].root.kind).toBe('split');
    expect(r2.nextTabs[1].activePaneId).toBe(makeTmuxCcPaneNodeId('cc-42', '%0'));

    // Exit removes only cc-42 tabs, keeping localTab intact
    const r3 = reconcileTmuxCcTabs(r2.nextTabs, { ...state2, connected: false, windows: [] }, 'exit');
    expect(r3.nextTabs).toEqual([localTab]);
    expect(r3.removedTabIds).toEqual([makeTmuxCcTabId('cc-42', '@1')]);
  });
});
