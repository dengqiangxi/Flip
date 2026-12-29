import type {
  EnvTag,
  PaneNode,
  SplitDirection,
  SplitNode,
  TabState,
  TmuxCcSessionState,
  TmuxLayoutNode,
} from '../types';
import { collectPanes, findPane } from '../state/workspace';

const MIN_SPLIT_RATIO = 0.15;
const MAX_SPLIT_RATIO = 0.85;

export function makeTmuxCcTabId(ccId: string, windowId: string): string {
  return `tmux-cc:${ccId}:${windowId}`;
}

export function makeTmuxCcPaneNodeId(ccId: string, paneId: string): string {
  return `tmux-cc-pane:${ccId}:${paneId}`;
}

export function findTmuxPaneIdForNode(pane: PaneNode, ccId: string): string | null {
  const prefix = `tmux-cc-pane:${ccId}:`;
  if (!pane.id.startsWith(prefix)) return null;
  const raw = pane.id.slice(prefix.length);
  return /^%\d+$/.test(raw) ? raw : null;
}

function clampRatio(r: number): number {
  if (!Number.isFinite(r)) return 0.5;
  return Math.min(MAX_SPLIT_RATIO, Math.max(MIN_SPLIT_RATIO, r));
}

function nodePrimarySpan(node: TmuxLayoutNode, direction: SplitDirection): number {
  return direction === 'horizontal' ? Math.max(1, node.width) : Math.max(1, node.height);
}

/**
 * Convert an N-ary tmux layout AST (`{...}` horizontal / `[...]` vertical) into Flip's binary
 * `SplitNode` tree while keeping pane IDs and split branch IDs deterministic so mounted xterm.js
 * instances survive layout updates cleanly.
 */
export function tmuxLayoutToSplitNode(
  node: TmuxLayoutNode,
  ccId: string,
  paneSessions: Record<string, string>,
  hostLabel: string,
  windowName: string,
): SplitNode | null {
  if (node.kind === 'pane') {
    const sessionId = paneSessions[node.paneId];
    if (!sessionId) return null;
    return {
      kind: 'pane',
      id: makeTmuxCcPaneNodeId(ccId, node.paneId),
      sessionId,
      title: `${hostLabel} · ${windowName} (${node.paneId})`,
    };
  }

  const direction: SplitDirection = node.orientation;
  const converted: Array<{ split: SplitNode; span: number }> = [];
  for (const child of node.children) {
    const built = tmuxLayoutToSplitNode(child, ccId, paneSessions, hostLabel, windowName);
    if (built) {
      converted.push({ split: built, span: nodePrimarySpan(child, direction) });
    }
  }
  if (converted.length === 0) return null;
  if (converted.length === 1) return converted[0].split;

  // Fold N children into nested binary splits preserving proportional sizes.
  let accSplit = converted[converted.length - 1].split;
  let accSpan = converted[converted.length - 1].span;
  for (let i = converted.length - 2; i >= 0; i--) {
    const cur = converted[i];
    const total = cur.span + accSpan;
    const ratio = clampRatio(total > 0 ? cur.span / total : 0.5);
    accSplit = {
      kind: 'split',
      id: `tmux-cc-split:${ccId}:${node.x}:${node.y}:${direction}:${i}`,
      direction,
      ratio,
      first: cur.split,
      second: accSplit,
    };
    accSpan = total;
  }
  return accSplit;
}

export interface ReconcileTmuxCcTabsResult {
  nextTabs: TabState[];
  activateTabId?: string;
  removedTabIds: string[];
  removedSessionIds: string[];
}

/**
 * Reconcile Flip's open `TabState[]` against the latest authoritative `TmuxCcSessionState`
 * snapshot without disturbing unrelated local or SSH tabs.
 */
export function reconcileTmuxCcTabs(
  tabs: TabState[],
  state: TmuxCcSessionState,
  kind: 'state' | 'exit' | string,
  envTag?: EnvTag | null,
): ReconcileTmuxCcTabsResult {
  const existingForCc = new Map<string, TabState>();
  const prevCcSessionIds = new Set<string>();
  for (const tb of tabs) {
    if (tb.tmuxCc?.ccId === state.ccId) {
      existingForCc.set(tb.tmuxCc.windowId, tb);
      for (const pane of collectPanes(tb.root)) {
        prevCcSessionIds.add(pane.sessionId);
      }
    }
  }

  if (kind === 'exit' || !state.connected || state.windows.length === 0) {
    const removedTabIds = tabs
      .filter((tb) => tb.tmuxCc?.ccId === state.ccId)
      .map((tb) => tb.id);
    if (removedTabIds.length === 0) {
      return { nextTabs: tabs, removedTabIds: [], removedSessionIds: [] };
    }
    return {
      nextTabs: tabs.filter((tb) => tb.tmuxCc?.ccId !== state.ccId),
      removedTabIds,
      removedSessionIds: [...prevCcSessionIds],
    };
  }

  const builtByWindowId = new Map<string, TabState>();
  const orderedWindowIds: string[] = [];
  let activeWindowTabId: string | undefined;

  for (const win of state.windows) {
    const root = tmuxLayoutToSplitNode(
      win.layout,
      state.ccId,
      win.paneSessions,
      state.hostLabel,
      win.name,
    );
    if (!root) continue;

    const tabId = makeTmuxCcTabId(state.ccId, win.windowId);
    const prev = existingForCc.get(win.windowId);
    const panes = collectPanes(root);
    const remoteActiveNodeId = win.activePaneId
      ? makeTmuxCcPaneNodeId(state.ccId, win.activePaneId)
      : null;

    let activePaneId = panes[0]?.id ?? '';
    if (prev && findPane(root, prev.activePaneId)) {
      activePaneId = prev.activePaneId;
    } else if (remoteActiveNodeId && findPane(root, remoteActiveNodeId)) {
      activePaneId = remoteActiveNodeId;
    }

    const title = `${state.hostLabel} · ${win.name || win.windowId}`;
    const nextTab: TabState = {
      id: tabId,
      title,
      customTitle: prev?.customTitle ?? null,
      root,
      activePaneId,
      envTag: envTag ?? prev?.envTag ?? null,
      pinned: prev?.pinned ?? false,
      unreadActivity: prev?.unreadActivity ?? false,
      bgAlert: prev?.bgAlert ?? null,
      tmuxCc: {
        ccId: state.ccId,
        windowId: win.windowId,
        hostId: state.hostId,
        sessionName: state.tmuxSessionName,
        readOnly: state.readOnly,
      },
    };
    builtByWindowId.set(win.windowId, nextTab);
    orderedWindowIds.push(win.windowId);
    if (win.active) {
      activeWindowTabId = tabId;
    }
  }

  const emittedWindowIds = new Set<string>();
  const removedTabIds: string[] = [];
  const nextTabs: TabState[] = [];

  for (const tb of tabs) {
    if (tb.tmuxCc?.ccId !== state.ccId) {
      nextTabs.push(tb);
      continue;
    }
    const updated = builtByWindowId.get(tb.tmuxCc.windowId);
    if (updated) {
      nextTabs.push(updated);
      emittedWindowIds.add(tb.tmuxCc.windowId);
    } else {
      removedTabIds.push(tb.id);
    }
  }

  for (const wid of orderedWindowIds) {
    if (!emittedWindowIds.has(wid)) {
      const created = builtByWindowId.get(wid);
      if (created) nextTabs.push(created);
    }
  }

  const nextCcSessionIds = new Set<string>();
  for (const tb of nextTabs) {
    if (tb.tmuxCc?.ccId === state.ccId) {
      for (const pane of collectPanes(tb.root)) {
        nextCcSessionIds.add(pane.sessionId);
      }
    }
  }
  const removedSessionIds = [...prevCcSessionIds].filter((sid) => !nextCcSessionIds.has(sid));

  // Activate the active remote tmux window on initial attach (when no tabs existed for this ccId)
  const activateTabId =
    existingForCc.size === 0
      ? activeWindowTabId ??
        (orderedWindowIds[0] ? makeTmuxCcTabId(state.ccId, orderedWindowIds[0]) : undefined)
      : undefined;

  return { nextTabs, activateTabId, removedTabIds, removedSessionIds };
}
