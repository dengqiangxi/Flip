import type { SplitDropPlacement } from '../types';

export interface DragRectLike {
  left: number;
  top: number;
  right: number;
  bottom: number;
  width: number;
  height: number;
}

export type TabDragHitTarget =
  | { kind: 'outside' }
  | { kind: 'tab'; targetTabId: string }
  | {
      kind: 'pane';
      targetTabId: string;
      targetPaneId: string;
      placement: SplitDropPlacement;
    }
  | { kind: 'none' };

/**
 * Computes the split placement (`left` | `right` | `top` | `bottom`) for a pointer
 * position inside a terminal pane rectangle.
 * Outer 30% edges select that direction; inner center defaults to left/right split
 * based on pointer half so dragging anywhere onto a pane always shows a clear target.
 */
export function computeSplitDropPlacement(
  clientX: number,
  clientY: number,
  rect: Pick<DragRectLike, 'left' | 'top' | 'width' | 'height'>,
): SplitDropPlacement {
  const rx = (clientX - rect.left) / Math.max(1, rect.width);
  const ry = (clientY - rect.top) / Math.max(1, rect.height);
  if (rx < 0.3) return 'left';
  if (rx > 0.7) return 'right';
  if (ry < 0.3) return 'top';
  if (ry > 0.7) return 'bottom';
  return rx < 0.5 ? 'left' : 'right';
}

function pointInRect(x: number, y: number, r: DragRectLike): boolean {
  return r.width > 0 && r.height > 0 && x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
}

/**
 * Resolves what a pointer-dragged tab is currently hovering over in the live DOM:
 * - Outside window bounds -> tear-off candidate
 * - Another tab in `.tabs-strip` -> reorder target
 * - Any visible `.terminal-pane[data-pane-id]` belonging to a different tab -> split target
 */
export function hitTestTabDragTarget(
  clientX: number,
  clientY: number,
  draggedTabId: string,
): TabDragHitTarget {
  if (
    clientX <= 4 ||
    clientY <= 4 ||
    clientX >= window.innerWidth - 4 ||
    clientY >= window.innerHeight - 4
  ) {
    return { kind: 'outside' };
  }

  const strip = document.querySelector<HTMLElement>('.tabs-strip');
  if (strip) {
    const stripRect = strip.getBoundingClientRect();
    if (pointInRect(clientX, clientY, stripRect)) {
      const tabEls = strip.querySelectorAll<HTMLElement>('[data-tab-id]');
      for (const el of tabEls) {
        const tid = el.dataset.tabId;
        if (!tid) continue;
        if (pointInRect(clientX, clientY, el.getBoundingClientRect())) {
          return { kind: 'tab', targetTabId: tid };
        }
      }
      return { kind: 'none' };
    }
  }

  const paneEls = document.querySelectorAll<HTMLElement>('.terminal-pane[data-pane-id]');
  for (const el of paneEls) {
    const paneId = el.dataset.paneId;
    const targetTabId = el.dataset.tabId;
    if (!paneId || !targetTabId || targetTabId === draggedTabId) continue;
    const rect = el.getBoundingClientRect();
    if (!pointInRect(clientX, clientY, rect)) continue;
    return {
      kind: 'pane',
      targetTabId,
      targetPaneId: paneId,
      placement: computeSplitDropPlacement(clientX, clientY, rect),
    };
  }

  return { kind: 'none' };
}

export type PaneDragHitTarget =
  | { kind: 'tabbar' }
  | { kind: 'pane'; targetPaneId: string; placement: SplitDropPlacement }
  | { kind: 'none' };

/**
 * Resolves what a dragged split-pane micro-header is hovering over:
 * - Over the top `.tabbar` -> detach that pane back into its own standalone tab
 * - Over a sibling `.terminal-pane[data-pane-id]` in the same tab -> rearrange/re-split
 */
export function hitTestPaneDragTarget(
  clientX: number,
  clientY: number,
  sourceTabId: string,
  sourcePaneId: string,
): PaneDragHitTarget {
  const tabbar = document.querySelector<HTMLElement>('.tabbar');
  if (tabbar && pointInRect(clientX, clientY, tabbar.getBoundingClientRect())) {
    return { kind: 'tabbar' };
  }

  const paneEls = document.querySelectorAll<HTMLElement>('.terminal-pane[data-pane-id]');
  for (const el of paneEls) {
    const paneId = el.dataset.paneId;
    const tabId = el.dataset.tabId;
    if (!paneId || paneId === sourcePaneId || tabId !== sourceTabId) continue;
    const rect = el.getBoundingClientRect();
    if (!pointInRect(clientX, clientY, rect)) continue;
    return {
      kind: 'pane',
      targetPaneId: paneId,
      placement: computeSplitDropPlacement(clientX, clientY, rect),
    };
  }

  return { kind: 'none' };
}
