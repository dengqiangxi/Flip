// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest';
import {
  computeSplitDropPlacement,
  hitTestPaneDragTarget,
  hitTestTabDragTarget,
} from './tabDragHitTest';

afterEach(() => {
  document.body.innerHTML = '';
});

describe('computeSplitDropPlacement', () => {
  const rect = { left: 100, top: 50, width: 1000, height: 600 };

  it('maps outer 30% edges to left, right, top, and bottom splits', () => {
    expect(computeSplitDropPlacement(200, 350, rect)).toBe('left');
    expect(computeSplitDropPlacement(950, 350, rect)).toBe('right');
    expect(computeSplitDropPlacement(600, 100, rect)).toBe('top');
    expect(computeSplitDropPlacement(600, 580, rect)).toBe('bottom');
  });

  it('maps interior center area smoothly to left or right split', () => {
    expect(computeSplitDropPlacement(520, 350, rect)).toBe('left');
    expect(computeSplitDropPlacement(680, 350, rect)).toBe('right');
  });

  it('hitTestTabDragTarget resolves visible other-tab terminal panes and ignores hidden/self panes', () => {
    Object.defineProperty(window, 'innerWidth', { value: 1200, configurable: true });
    Object.defineProperty(window, 'innerHeight', { value: 800, configurable: true });

    const hiddenPane = document.createElement('div');
    hiddenPane.className = 'terminal-pane';
    hiddenPane.dataset.paneId = 'p-hidden';
    hiddenPane.dataset.tabId = 'tab-2';
    hiddenPane.getBoundingClientRect = () =>
      ({ left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 }) as DOMRect;
    document.body.appendChild(hiddenPane);

    const visiblePane = document.createElement('div');
    visiblePane.className = 'terminal-pane';
    visiblePane.dataset.paneId = 'p-active';
    visiblePane.dataset.tabId = 'tab-2';
    visiblePane.getBoundingClientRect = () =>
      ({ left: 200, top: 44, right: 1200, bottom: 760, width: 1000, height: 716 }) as DOMRect;
    document.body.appendChild(visiblePane);

    // Dragging tab-1 onto right half of tab-2 pane hits split target
    expect(hitTestTabDragTarget(1050, 400, 'tab-1')).toEqual({
      kind: 'pane',
      targetTabId: 'tab-2',
      targetPaneId: 'p-active',
      placement: 'right',
    });

    // Dragging tab-2 onto its own pane does not split with itself
    expect(hitTestTabDragTarget(1050, 400, 'tab-2')).toEqual({ kind: 'none' });

    // Dragging near window edge detects outside tear-off
    expect(hitTestTabDragTarget(2, 400, 'tab-1')).toEqual({ kind: 'outside' });
  });

  it('hitTestPaneDragTarget resolves tabbar detach and sibling pane rearrange', () => {
    const tabbar = document.createElement('header');
    tabbar.className = 'tabbar';
    tabbar.getBoundingClientRect = () =>
      ({ left: 0, top: 0, right: 1200, bottom: 44, width: 1200, height: 44 }) as DOMRect;
    document.body.appendChild(tabbar);

    const sibling = document.createElement('div');
    sibling.className = 'terminal-pane';
    sibling.dataset.paneId = 'p2';
    sibling.dataset.tabId = 'tab-1';
    sibling.getBoundingClientRect = () =>
      ({ left: 200, top: 44, right: 1200, bottom: 400, width: 1000, height: 356 }) as DOMRect;
    document.body.appendChild(sibling);

    expect(hitTestPaneDragTarget(400, 20, 'tab-1', 'p1')).toEqual({ kind: 'tabbar' });
    expect(hitTestPaneDragTarget(1050, 200, 'tab-1', 'p1')).toEqual({
      kind: 'pane',
      targetPaneId: 'p2',
      placement: 'right',
    });
    expect(hitTestPaneDragTarget(1050, 200, 'tab-1', 'p2')).toEqual({ kind: 'none' });
  });
});
