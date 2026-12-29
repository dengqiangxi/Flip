import type {
  EnvTag,
  LiveLayoutNode,
  LiveWindowLayoutDoc,
  PaneNode,
  SessionInfo,
  SplitDirection,
  SplitDropPlacement,
  SplitNode,
  SplitRecordingLayoutNode,
  TabState,
  TmuxSessionBinding,
  TmuxWorkspaceRestoreRef,
} from '../types';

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
  pendingRemoteRestore?: PaneNode['pendingRemoteRestore'],
): SplitNode {
  if (node.kind === 'pane') {
    if (node.id !== targetPaneId) return node;
    return { kind: 'pane', id: node.id, sessionId: newSessionId, title, pendingRemoteRestore };
  }
  return {
    ...node,
    first: replacePaneSession(node.first, targetPaneId, newSessionId, title, pendingRemoteRestore),
    second: replacePaneSession(node.second, targetPaneId, newSessionId, title, pendingRemoteRestore),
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

export function cyclePaneId(node: SplitNode, targetPaneId: string, delta: 1 | -1): string | null {
  const panes = collectPanes(node);
  if (panes.length <= 1) return null;
  const idx = panes.findIndex((p) => p.id === targetPaneId);
  const base = idx < 0 ? 0 : idx;
  return panes[(base + delta + panes.length) % panes.length].id;
}

interface PaneRect {
  id: string;
  x: number;
  y: number;
  w: number;
  h: number;
}

function layoutPaneRects(node: SplitNode, x: number, y: number, w: number, h: number, out: PaneRect[]): void {
  if (node.kind === 'pane') {
    out.push({ id: node.id, x, y, w, h });
    return;
  }
  if (node.direction === 'horizontal') {
    const w1 = w * node.ratio;
    layoutPaneRects(node.first, x, y, w1, h, out);
    layoutPaneRects(node.second, x + w1, y, w - w1, h, out);
  } else {
    const h1 = h * node.ratio;
    layoutPaneRects(node.first, x, y, w, h1, out);
    layoutPaneRects(node.second, x, y + h1, w, h - h1, out);
  }
}

export function findAdjacentPaneId(
  root: SplitNode,
  activePaneId: string,
  direction: 'left' | 'right' | 'up' | 'down',
): string | null {
  const rects: PaneRect[] = [];
  layoutPaneRects(root, 0, 0, 1000, 1000, rects);
  const cur = rects.find((r) => r.id === activePaneId);
  if (!cur || rects.length <= 1) return null;

  const curCx = cur.x + cur.w / 2;
  const curCy = cur.y + cur.h / 2;
  let bestId: string | null = null;
  let bestScore = Number.POSITIVE_INFINITY;

  for (const r of rects) {
    if (r.id === cur.id) continue;
    const cx = r.x + r.w / 2;
    const cy = r.y + r.h / 2;
    const dx = cx - curCx;
    const dy = cy - curCy;

    let primaryDist = 0;
    let secondaryDist = 0;
    let overlaps = false;

    if (direction === 'left') {
      if (r.x + r.w > cur.x + 1 && dx >= -1) continue;
      if (dx >= 0) continue;
      primaryDist = Math.abs(cur.x - (r.x + r.w));
      secondaryDist = Math.abs(dy);
      overlaps = Math.min(cur.y + cur.h, r.y + r.h) - Math.max(cur.y, r.y) > 2;
    } else if (direction === 'right') {
      if (dx <= 0) continue;
      primaryDist = Math.abs(r.x - (cur.x + cur.w));
      secondaryDist = Math.abs(dy);
      overlaps = Math.min(cur.y + cur.h, r.y + r.h) - Math.max(cur.y, r.y) > 2;
    } else if (direction === 'up') {
      if (dy >= 0) continue;
      primaryDist = Math.abs(cur.y - (r.y + r.h));
      secondaryDist = Math.abs(dx);
      overlaps = Math.min(cur.x + cur.w, r.x + r.w) - Math.max(cur.x, r.x) > 2;
    } else {
      if (dy <= 0) continue;
      primaryDist = Math.abs(r.y - (cur.y + cur.h));
      secondaryDist = Math.abs(dx);
      overlaps = Math.min(cur.x + cur.w, r.x + r.w) - Math.max(cur.x, r.x) > 2;
    }

    const score = primaryDist * 4 + secondaryDist + (overlaps ? 0 : 1200);
    if (score < bestScore) {
      bestScore = score;
      bestId = r.id;
    }
  }
  return bestId;
}

function splitEqualChain(nodes: SplitNode[], direction: SplitDirection): SplitNode {
  if (nodes.length === 1) return nodes[0];
  const mid = Math.ceil(nodes.length / 2);
  const left = splitEqualChain(nodes.slice(0, mid), direction);
  const right = splitEqualChain(nodes.slice(mid), direction);
  return {
    kind: 'split',
    id: nextUiId('split'),
    direction,
    ratio: Number((mid / nodes.length).toFixed(3)),
    first: left,
    second: right,
  };
}

/** Build a balanced multi-pane split tree for MCP `open_group_split` (1–6 panes). */
export function buildBalancedSplitTree(
  panes: PaneNode[],
  direction: 'grid' | 'horizontal' | 'vertical' | string = 'grid',
): SplitNode {
  if (panes.length === 1) return panes[0];
  if (direction === 'horizontal' || direction === 'vertical') {
    return splitEqualChain(panes, direction);
  }
  if (panes.length === 2) {
    return splitEqualChain(panes, 'horizontal');
  }
  // Grid: split into 2 balanced rows (each row splits panes horizontally)
  const topCount = Math.ceil(panes.length / 2);
  const topRow = splitEqualChain(panes.slice(0, topCount), 'horizontal');
  const bottomRow = splitEqualChain(panes.slice(topCount), 'horizontal');
  return {
    kind: 'split',
    id: nextUiId('split'),
    direction: 'vertical',
    ratio: 0.5,
    first: topRow,
    second: bottomRow,
  };
}

/** Merge an incoming dragged SplitNode beside `targetPaneId` in the requested edge placement. */
export function splitPaneWithNode(
  node: SplitNode,
  targetPaneId: string,
  incoming: SplitNode,
  placement: SplitDropPlacement,
): SplitNode {
  if (node.kind === 'pane') {
    if (node.id !== targetPaneId) return node;
    const direction: SplitDirection =
      placement === 'left' || placement === 'right' ? 'horizontal' : 'vertical';
    const incomingFirst = placement === 'left' || placement === 'top';
    return {
      kind: 'split',
      id: nextUiId('split'),
      direction,
      ratio: 0.5,
      first: incomingFirst ? incoming : node,
      second: incomingFirst ? node : incoming,
    };
  }
  return {
    ...node,
    first: splitPaneWithNode(node.first, targetPaneId, incoming, placement),
    second: splitPaneWithNode(node.second, targetPaneId, incoming, placement),
  };
}

/** Recursively reset every split container ratio in a split tree back to 50/50. */
export function equalizeSplits(node: SplitNode): SplitNode {
  if (node.kind === 'pane') return node;
  return {
    ...node,
    ratio: 0.5,
    first: equalizeSplits(node.first),
    second: equalizeSplits(node.second),
  };
}

/** Recursively toggle split directions between horizontal (left/right) and vertical (top/bottom). */
export function rotateSplitDirections(node: SplitNode): SplitNode {
  if (node.kind === 'pane') return node;
  return {
    ...node,
    direction: node.direction === 'horizontal' ? 'vertical' : 'horizontal',
    first: rotateSplitDirections(node.first),
    second: rotateSplitDirections(node.second),
  };
}

/** Move an existing pane inside a split tree to a new edge beside `targetPaneId`. */
export function movePaneInSplit(
  root: SplitNode,
  sourcePaneId: string,
  targetPaneId: string,
  placement: SplitDropPlacement,
): SplitNode {
  if (sourcePaneId === targetPaneId) return root;
  const sourcePane = findPane(root, sourcePaneId);
  if (!sourcePane || !findPane(root, targetPaneId)) return root;
  const withoutSource = removePane(root, sourcePaneId);
  if (!withoutSource) return root;
  return splitPaneWithNode(withoutSource, targetPaneId, sourcePane, placement);
}

export interface PersistableSession {
  kind: string;
  hostId: string | null;
  shell?: string;
  title?: string;
  cwd?: string | null;
  privateMode?: boolean;
  tmuxBinding?: TmuxSessionBinding | null;
}

export interface PersistedLayoutNode {
  kind: 'pane' | 'split';
  hostId?: string | null;
  useMosh?: boolean;
  quickConnect?: string | null;
  cwd?: string | null;
  tmuxRestore?: TmuxWorkspaceRestoreRef | null;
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
    customTitle?: string | null;
    envTag?: EnvTag | null;
    pinned?: boolean;
    groupPath?: string | null;
    root: PersistedLayoutNode;
  }>;
}

function deriveQuickConnectTarget(sess: PersistableSession): string | null {
  const rawShell = sess.shell?.trim();
  if (!rawShell) return null;
  const lastColon = rawShell.lastIndexOf(':');
  let hostPort = rawShell;
  if (lastColon > 0) {
    const host = rawShell.slice(0, lastColon).trim();
    const port = rawShell.slice(lastColon + 1).trim();
    if (host && /^\d+$/.test(port)) {
      hostPort =
        host.includes(':') && !host.startsWith('[') ? `[${host}]:${port}` : `${host}:${port}`;
    }
  }
  const rawTitle = sess.title?.trim() ?? '';
  const atIdx = rawTitle.lastIndexOf('@');
  if (atIdx > 0) {
    const user = rawTitle.slice(0, atIdx).trim();
    if (user) {
      return `${user}@${hostPort}`;
    }
  }
  return hostPort;
}

function stripNode(
  node: SplitNode,
  sessions?: Record<string, PersistableSession>,
): PersistedLayoutNode | null {
  if (node.kind === 'pane') {
    // v0.6.0 CR P1-07: Preserve unconfirmed pendingTmuxRestore placeholders across consecutive
    // Flip restarts BEFORE looking up `sessions[node.sessionId]`, because placeholder panes
    // intentionally do NOT spawn any local PTY session.
    if (node.pendingTmuxRestore) {
      return {
        kind: 'pane',
        hostId: node.pendingTmuxRestore.hostId,
        useMosh: false,
        tmuxRestore: node.pendingTmuxRestore,
      };
    }
    if (node.pendingRemoteRestore) {
      const { hostId, quickConnect, useMosh } = node.pendingRemoteRestore;
      return { kind: 'pane', hostId, quickConnect, useMosh };
    }
    const sess = sessions?.[node.sessionId];
    // Never persist ephemeral private sessions into workspace recovery JSON
    if (sess?.privateMode) {
      return null;
    }
    if (sess && sess.hostId && (sess.kind === 'ssh' || sess.kind === 'mosh')) {
      const tb = sess.kind === 'ssh' ? sess.tmuxBinding : null;
      if (tb) {
        return {
          kind: 'pane',
          hostId: sess.hostId,
          useMosh: false,
          tmuxRestore: {
            hostId: sess.hostId,
            hostLabel: sess.title ?? null,
            sessionName: tb.sessionName,
            sessionId: tb.sessionId ?? null,
            socketName: tb.socketName ?? null,
            readOnly: Boolean(tb.readOnly),
            expectedIdentity: tb.identity ?? null,
          },
        };
      }
      return { kind: 'pane', hostId: sess.hostId, useMosh: sess.kind === 'mosh' };
    }
    if (sess && sess.kind === 'ssh' && !sess.hostId) {
      const quickConnect = deriveQuickConnectTarget(sess);
      if (quickConnect) {
        return { kind: 'pane', quickConnect };
      }
    }
    if (sess && sess.kind === 'local' && sess.cwd) {
      return { kind: 'pane', cwd: sess.cwd };
    }
    return { kind: 'pane' };
  }
  const first = stripNode(node.first, sessions);
  const second = stripNode(node.second, sessions);
  if (!first && !second) return null;
  if (!first) return second;
  if (!second) return first;
  return {
    kind: 'split',
    direction: node.direction,
    ratio: Number(node.ratio.toFixed(3)),
    first,
    second,
  };
}

export function serializeWorkspaceLayout(
  tabs: TabState[],
  activeTabId: string,
  sessions?: Record<string, PersistableSession>,
): string {
  const persistedTabs: PersistedWorkspace['tabs'] = [];
  const ccIdToPersistedIndex = new Map<string, number>();
  let nextActiveIdx = 0;
  for (const t of tabs) {
    if (t.tmuxCc) {
      const existingIdx = ccIdToPersistedIndex.get(t.tmuxCc.ccId);
      if (existingIdx !== undefined) {
        if (t.id === activeTabId) {
          nextActiveIdx = existingIdx;
        }
        continue;
      }
      const panes = collectPanes(t.root);
      const firstSess = panes.map((p) => sessions?.[p.sessionId]).find(Boolean);
      if (firstSess?.privateMode) continue;
      const tb = firstSess?.tmuxBinding ?? null;
      const singlePane: PersistedLayoutNode = {
        kind: 'pane',
        hostId: t.tmuxCc.hostId,
        useMosh: false,
        tmuxRestore: {
          hostId: t.tmuxCc.hostId,
          hostLabel: firstSess?.title ?? t.title,
          sessionName: tb?.sessionName ?? t.tmuxCc.sessionName,
          sessionId: tb?.sessionId ?? null,
          socketName: tb?.socketName ?? null,
          readOnly: Boolean(tb?.readOnly ?? t.tmuxCc.readOnly),
          expectedIdentity: tb?.identity ?? null,
        },
      };
      const idx = persistedTabs.length;
      ccIdToPersistedIndex.set(t.tmuxCc.ccId, idx);
      if (t.id === activeTabId) {
        nextActiveIdx = idx;
      }
      persistedTabs.push({
        title: t.customTitle || t.title,
        ...(t.customTitle ? { customTitle: t.customTitle } : {}),
        ...(t.envTag ? { envTag: t.envTag } : {}),
        ...(t.pinned ? { pinned: true } : {}),
        ...(t.mcpGroupPath ? { groupPath: t.mcpGroupPath } : {}),
        root: singlePane,
      });
      continue;
    }
    const stripped = stripNode(t.root, sessions);
    if (!stripped) continue;
    if (t.id === activeTabId) {
      nextActiveIdx = persistedTabs.length;
    }
    persistedTabs.push({
      title: t.customTitle || t.title,
      ...(t.customTitle ? { customTitle: t.customTitle } : {}),
      ...(t.envTag ? { envTag: t.envTag } : {}),
      ...(t.pinned ? { pinned: true } : {}),
      ...(t.mcpGroupPath ? { groupPath: t.mcpGroupPath } : {}),
      root: stripped,
    });
  }
  const payload: PersistedWorkspace = {
    version: 1,
    activeTabIndex: persistedTabs.length > 0 ? Math.min(nextActiveIdx, persistedTabs.length - 1) : 0,
    tabs: persistedTabs,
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

/** Build a split-recording layout tree mapping each recording pane (active or recently finished in this split) to its `logId`. */
export function buildSplitRecordingLayout(
  node: SplitNode,
  sessions: Record<string, { recordingLogId?: string | null; title?: string; privateMode?: boolean }>,
  retainedPaneLogs?: Map<string, { logId: string; title: string }>,
): { layout: SplitRecordingLayoutNode | null; logIds: string[] } {
  if (node.kind === 'pane') {
    const sess = sessions[node.sessionId];
    if (sess?.privateMode) return { layout: null, logIds: [] };
    const activeLogId = sess?.recordingLogId ?? null;
    const retained = retainedPaneLogs?.get(node.id);
    const logId = activeLogId || retained?.logId || null;
    if (!logId) return { layout: null, logIds: [] };
    return {
      layout: { kind: 'pane', logId, title: sess?.title || retained?.title || node.title },
      logIds: [logId],
    };
  }
  const left = buildSplitRecordingLayout(node.first, sessions, retainedPaneLogs);
  const right = buildSplitRecordingLayout(node.second, sessions, retainedPaneLogs);
  if (!left.layout && !right.layout) return { layout: null, logIds: [] };
  if (!left.layout) return right;
  if (!right.layout) return left;
  return {
    layout: {
      kind: 'split',
      direction: node.direction,
      ratio: Number(node.ratio.toFixed(3)),
      first: left.layout,
      second: right.layout,
    },
    logIds: [...left.logIds, ...right.logIds],
  };
}

function toLiveLayoutNode(node: SplitNode): LiveLayoutNode {
  if (node.kind === 'pane') {
    return {
      kind: 'pane',
      id: node.id,
      sessionId: node.sessionId,
      title: node.title,
    };
  }
  return {
    kind: 'split',
    id: node.id,
    direction: node.direction,
    ratio: Number(Math.min(0.85, Math.max(0.15, node.ratio)).toFixed(4)),
    first: toLiveLayoutNode(node.first),
    second: toLiveLayoutNode(node.second),
  };
}

/**
 * Serialize this window's live tab + split tree (bound by real `sessionId`) for RAM-only
 * WebView reload recovery (v0.2 M4). Isolated per window by the Rust backend.
 * Native `tmux -CC` tabs are excluded here because they hydrate authoritatively from `tmuxCcList()`.
 */
export function serializeLiveWindowLayout(
  tabs: TabState[],
  activeTabId: string,
  zoomedPaneByTab?: Record<string, string | null>,
): string {
  const nonCcTabs = tabs.filter((t) => !t.tmuxCc);
  const doc: LiveWindowLayoutDoc = {
    version: 1,
    activeTabId: nonCcTabs.some((t) => t.id === activeTabId)
      ? activeTabId
      : nonCcTabs[0]?.id ?? '',
    tabs: nonCcTabs.map((t) => {
      const panes = collectPanes(t.root);
      const rawZoom = zoomedPaneByTab?.[t.id] ?? null;
      const zoomedPaneId =
        rawZoom && panes.length > 1 && panes.some((p) => p.id === rawZoom) ? rawZoom : undefined;
      return {
        id: t.id,
        title: t.title,
        ...(t.customTitle ? { customTitle: t.customTitle } : {}),
        activePaneId: t.activePaneId,
        ...(t.envTag ? { envTag: t.envTag } : {}),
        ...(t.pinned ? { pinned: true } : {}),
        ...(t.mcpGroupPath ? { mcpGroupPath: t.mcpGroupPath } : {}),
        ...(zoomedPaneId ? { zoomedPaneId } : {}),
        root: toLiveLayoutNode(t.root),
      };
    }),
  };
  return JSON.stringify(doc);
}

function hydrateLiveLayoutNode(
  node: LiveLayoutNode,
  liveById: Map<string, SessionInfo>,
  claimed: Set<string>,
): SplitNode | null {
  if (!node || typeof node !== 'object') return null;
  if (node.kind === 'pane') {
    const sess = liveById.get(node.sessionId);
    if (!sess || claimed.has(node.sessionId)) return null;
    claimed.add(node.sessionId);
    return {
      kind: 'pane',
      id: node.id || nextUiId('pane'),
      sessionId: sess.sessionId,
      title: node.title || sess.title,
    };
  }
  if (node.kind === 'split') {
    const first = hydrateLiveLayoutNode(node.first, liveById, claimed);
    const second = hydrateLiveLayoutNode(node.second, liveById, claimed);
    if (!first && !second) return null;
    if (!first) return second;
    if (!second) return first;
    const rawRatio = typeof node.ratio === 'number' && Number.isFinite(node.ratio) ? node.ratio : 0.5;
    return {
      kind: 'split',
      id: node.id || nextUiId('split'),
      direction: node.direction === 'vertical' ? 'vertical' : 'horizontal',
      ratio: Math.min(0.85, Math.max(0.15, rawRatio)),
      first,
      second,
    };
  }
  return null;
}

export interface RecoveredLiveWindowLayout {
  tabs: TabState[];
  activeTabId: string;
  zoomedPaneByTab: Record<string, string | null>;
  recoveredFromLayout: boolean;
}

/**
 * Recover this window's split trees after a WebView reload:
 * - Matches only sessions present in `windowLiveSessions` (already filtered to this window).
 * - Automatically collapses single-survivor split nodes cleanly.
 * - Preserves split ratios, active pane, zoomed pane, envTag, pinned, and customTitle.
 * - Appends any unclaimed live sessions owned by this window as tabs at the end (zero session loss).
 */
export function recoverLiveWindowLayout(
  layoutJson: string | null,
  windowLiveSessions: SessionInfo[],
): RecoveredLiveWindowLayout {
  const liveById = new Map<string, SessionInfo>();
  for (const s of windowLiveSessions) {
    liveById.set(s.sessionId, s);
  }
  const claimed = new Set<string>();
  const tabs: TabState[] = [];
  const zoomedPaneByTab: Record<string, string | null> = {};
  let parsedActiveTabId = '';
  let recoveredFromLayout = false;

  if (layoutJson) {
    try {
      const parsed = JSON.parse(layoutJson) as LiveWindowLayoutDoc;
      if (parsed && parsed.version === 1 && Array.isArray(parsed.tabs)) {
        parsedActiveTabId = typeof parsed.activeTabId === 'string' ? parsed.activeTabId : '';
        for (const tSpec of parsed.tabs) {
          if (!tSpec || !tSpec.root) continue;
          const root = hydrateLiveLayoutNode(tSpec.root, liveById, claimed);
          if (!root) continue;
          const survivingPanes = collectPanes(root);
          const tabId = tSpec.id || nextUiId('tab');
          const activePaneId = survivingPanes.some((p) => p.id === tSpec.activePaneId)
            ? tSpec.activePaneId
            : survivingPanes[0].id;
          if (
            tSpec.zoomedPaneId &&
            survivingPanes.length > 1 &&
            survivingPanes.some((p) => p.id === tSpec.zoomedPaneId)
          ) {
            zoomedPaneByTab[tabId] = tSpec.zoomedPaneId;
          }
          tabs.push({
            id: tabId,
            title: tSpec.title || survivingPanes[0].title,
            customTitle: tSpec.customTitle || undefined,
            root,
            activePaneId,
            envTag: tSpec.envTag || undefined,
            pinned: Boolean(tSpec.pinned),
            mcpGroupPath: tSpec.mcpGroupPath ?? null,
          });
        }
        if (tabs.length > 0) {
          recoveredFromLayout = true;
        }
      }
    } catch {
      // Ignore corrupt live snapshot and fall back to appending live sessions
    }
  }

  // Append any orphan live sessions owned by this window so zero sessions are ever lost
  for (const s of windowLiveSessions) {
    if (claimed.has(s.sessionId)) continue;
    claimed.add(s.sessionId);
    const pane: PaneNode = {
      kind: 'pane',
      id: nextUiId('pane'),
      sessionId: s.sessionId,
      title: s.title,
    };
    tabs.push({
      id: nextUiId('tab'),
      title: s.title,
      root: pane,
      activePaneId: pane.id,
    });
  }

  const activeTabId = tabs.some((t) => t.id === parsedActiveTabId)
    ? parsedActiveTabId
    : tabs[0]?.id ?? '';

  return {
    tabs,
    activeTabId,
    zoomedPaneByTab,
    recoveredFromLayout,
  };
}

export const WORKSPACE_SAVE_ERROR_TOAST_COOLDOWN_MS = 15_000;

export interface WorkspaceSaveTracker {
  pending?: Promise<boolean>;
  lastSavedJson: string | null;
  lastErrorToastAt: number;
}

export interface PersistWorkspaceSnapshotOptions {
  tracker: WorkspaceSaveTracker;
  json: string;
  saveWorkspace: (json: string) => Promise<void>;
  onError?: (err: unknown) => void;
  suppressToast?: boolean;
  now?: () => number;
  toastCooldownMs?: number;
}

/**
 * Persists a serialized workspace snapshot only when it differs from the last
 * successfully persisted snapshot. If `saveWorkspace` rejects, `lastSavedJson`
 * is left untouched so subsequent calls remain eligible to retry, and `onError`
 * is throttled (and skipped when `suppressToast` is true, e.g. on beforeunload).
 */
export async function persistWorkspaceSnapshot(options: PersistWorkspaceSnapshotOptions): Promise<boolean> {
  const { tracker } = options;
  // Compare against the last committed snapshot only after earlier writes finish.
  while (tracker.pending) await tracker.pending;
  tracker.pending = writeWorkspaceSnapshot(options);
  try {
    return await tracker.pending;
  } finally {
    delete tracker.pending;
  }
}

async function writeWorkspaceSnapshot({
  tracker,
  json,
  saveWorkspace,
  onError,
  suppressToast = false,
  now = () => Date.now(),
  toastCooldownMs = WORKSPACE_SAVE_ERROR_TOAST_COOLDOWN_MS,
}: PersistWorkspaceSnapshotOptions): Promise<boolean> {
  if (json === tracker.lastSavedJson) return false;
  try {
    await saveWorkspace(json);
    tracker.lastSavedJson = json;
    return true;
  } catch (err) {
    if (!suppressToast && onError) {
      const ts = now();
      if (tracker.lastErrorToastAt === 0 || ts - tracker.lastErrorToastAt >= toastCooldownMs) {
        tracker.lastErrorToastAt = ts;
        onError(err);
      }
    }
    return false;
  }
}
