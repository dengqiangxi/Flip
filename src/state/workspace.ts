import type { PaneNode, SplitDirection, SplitNode, TabState } from '../types';

let idCounter = 1;

export function nextUiId(prefix: string): string {
  idCounter += 1;
  return `${prefix}-${Date.now().toString(36)}-${idCounter}`;
}

export function collectPanes(node: SplitNode): PaneNode[] {
  if (node.kind === 'pane') return [node];
  return [...collectPanes(node.first), ...collectPanes(node.second)];
}

export function findPane(node: SplitNode, paneId: string): PaneNode | null {
  if (node.kind === 'pane') {
    return node.id === paneId ? node : null;
  }
  return findPane(node.first, paneId) ?? findPane(node.second, paneId);
}

export function splitPane(
  node: SplitNode,
  targetPaneId: string,
  direction: SplitDirection,
  newPane: PaneNode,
): SplitNode {
  if (node.kind === 'pane') {
    if (node.id !== targetPaneId) return node;
    return {
      kind: 'split',
      id: nextUiId('split'),
      direction,
      ratio: 0.5,
      first: node,
      second: newPane,
    };
  }
  return {
    ...node,
    first: splitPane(node.first, targetPaneId, direction, newPane),
    second: splitPane(node.second, targetPaneId, direction, newPane),
  };
}

export function removePane(node: SplitNode, targetPaneId: string): SplitNode | null {
  if (node.kind === 'pane') {
    return node.id === targetPaneId ? null : node;
  }
  const nextFirst = removePane(node.first, targetPaneId);
  const nextSecond = removePane(node.second, targetPaneId);
  if (!nextFirst && !nextSecond) return null;
  if (!nextFirst) return nextSecond;
  if (!nextSecond) return nextFirst;
  return {
    ...node,
    first: nextFirst,
    second: nextSecond,
  };
}

export function replacePaneSession(
  node: SplitNode,
  targetPaneId: string,
  newSessionId: string,
  title: string,
): SplitNode {
  if (node.kind === 'pane') {
    if (node.id !== targetPaneId) return node;
    return { ...node, sessionId: newSessionId, title };
  }
  return {
    ...node,
    first: replacePaneSession(node.first, targetPaneId, newSessionId, title),
    second: replacePaneSession(node.second, targetPaneId, newSessionId, title),
  };
}

export function updateSplitRatio(
  node: SplitNode,
  splitId: string,
  ratio: number,
): SplitNode {
  if (node.kind === 'pane') return node;
  if (node.id === splitId) {
    return { ...node, ratio: Math.min(0.85, Math.max(0.15, ratio)) };
  }
  return {
    ...node,
    first: updateSplitRatio(node.first, splitId, ratio),
    second: updateSplitRatio(node.second, splitId, ratio),
  };
}

export function findSiblingPaneId(node: SplitNode, targetPaneId: string): string | null {
  const panes = collectPanes(node);
  const idx = panes.findIndex((p) => p.id === targetPaneId);
  if (idx === -1) return panes[0]?.id ?? null;
  if (panes.length <= 1) return null;
  return panes[idx > 0 ? idx - 1 : 1].id;
}

export interface PersistedLayoutNode {
  kind: 'pane' | 'split';
  hostId?: string | null;
  useMosh?: boolean;
  direction?: SplitDirection;
  ratio?: number;
  first?: PersistedLayoutNode;
  second?: PersistedLayoutNode;
}

export interface PersistedWorkspace {
  version: 1;
  activeTabIndex: number;
  tabs: Array<{
    title: string;
    root: PersistedLayoutNode;
  }>;
}

function stripNode(
  node: SplitNode,
  sessions?: Record<string, { kind: string; hostId: string | null }>,
): PersistedLayoutNode {
  if (node.kind === 'pane') {
    const sess = sessions?.[node.sessionId];
    if (sess && sess.hostId && (sess.kind === 'ssh' || sess.kind === 'mosh')) {
      return { kind: 'pane', hostId: sess.hostId, useMosh: sess.kind === 'mosh' };
    }
    return { kind: 'pane' };
  }
  return {
    kind: 'split',
    direction: node.direction,
    ratio: Number(node.ratio.toFixed(3)),
    first: stripNode(node.first, sessions),
    second: stripNode(node.second, sessions),
  };
}

export function serializeWorkspaceLayout(
  tabs: TabState[],
  activeTabId: string,
  sessions?: Record<string, { kind: string; hostId: string | null }>,
): string {
  const activeTabIndex = Math.max(
    0,
    tabs.findIndex((t) => t.id === activeTabId),
  );
  const payload: PersistedWorkspace = {
    version: 1,
    activeTabIndex,
    tabs: tabs.map((t) => ({
      title: t.customTitle || t.title,
      root: stripNode(t.root, sessions),
    })),
  };
  return JSON.stringify(payload);
}

export function parseWorkspaceLayout(raw: string | null): PersistedWorkspace | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as PersistedWorkspace;
    if (parsed && parsed.version === 1 && Array.isArray(parsed.tabs) && parsed.tabs.length > 0) {
      return parsed;
    }
  } catch {
    // Ignore corrupt workspace snapshot
  }
  return null;
}
