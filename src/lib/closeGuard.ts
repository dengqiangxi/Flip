import type { HostRecord, PaneNode, SessionInfo, TabState } from '../types';
import { collectPanes, findPane } from '../state/workspace';
import { inferEnvFromText, inferHostEnv } from '../components/Sidebar';

export interface ProtectedSessionSummary {
  sessionId: string;
  label: string;
  status: string;
  isProd: boolean;
  isPinnedTab: boolean;
  kind: SessionInfo['kind'];
}

export type ArmedCloseKind = 'tab' | 'pane' | 'close_others' | 'close_right';

export interface ArmedCloseState {
  kind: ArmedCloseKind;
  tabId: string;
  paneId?: string;
  targetKey: string;
  message: string;
  expiresAt: number;
}

export const CLOSE_CONFIRM_TIMEOUT_MS = 4000;

export function isLiveSession(info: SessionInfo | undefined): info is SessionInfo {
  if (!info) return false;
  return info.state !== 'exited' && info.state !== 'closed' && info.state !== 'failed';
}

export function isGuardedSession(
  tab: TabState,
  info: SessionInfo | undefined,
): boolean {
  if (!info || !isLiveSession(info)) return false;
  if (info.kind === 'ssh') return true;
  if (tab.envTag === 'prod') return true;
  return false;
}

export function shouldGuardTabClose(
  tab: TabState,
  sessions: Record<string, SessionInfo>,
  confirmOnClose: boolean,
): boolean {
  if (!confirmOnClose) return false;
  const panes = collectPanes(tab.root);
  return panes.some((p) => isGuardedSession(tab, sessions[p.sessionId]));
}

export function shouldGuardPaneClose(
  tab: TabState,
  paneId: string,
  sessions: Record<string, SessionInfo>,
  confirmOnClose: boolean,
): boolean {
  if (!confirmOnClose) return false;
  const pane = findPane(tab.root, paneId);
  if (!pane) return false;
  return isGuardedSession(tab, sessions[pane.sessionId]);
}

export function shouldGuardBulkClose(
  tabsToClose: TabState[],
  sessions: Record<string, SessionInfo>,
  confirmOnClose: boolean,
): boolean {
  if (!confirmOnClose) return false;
  return tabsToClose.some((tab) => !tab.pinned && shouldGuardTabClose(tab, sessions, true));
}

export function isArmedCloseMatch(
  armed: ArmedCloseState | null,
  tabs: TabState[],
  kind: ArmedCloseKind,
  tabId: string,
  paneId?: string,
  nowMs: number = Date.now(),
): boolean {
  if (!armed) return false;
  if (nowMs >= armed.expiresAt) return false;
  if (armed.kind !== kind || armed.tabId !== tabId) return false;
  if (kind === 'pane' && armed.paneId !== paneId) return false;
  return isArmedCloseTargetAlive(armed, tabs);
}

// A close shortcut always means the active pane. Never redirect another pending close.
export function resolveCloseShortcutPane(
  tabs: TabState[],
  activeTabId: string,
  armed: ArmedCloseState | null,
  repeat = false,
): string | null {
  const tab = tabs.find((item) => item.id === activeTabId);
  if (!tab || repeat) return null;
  if (armed && !isArmedCloseMatch(armed, tabs, 'pane', tab.id, tab.activePaneId)) return null;
  return tab.activePaneId;
}

// A confirmation expires when a pane is replaced, pinned, or added to a bulk close.
export function closeTargetKey(tabs: TabState[], kind: ArmedCloseKind, tabId: string, paneId?: string): string {
  const index = tabs.findIndex((tab) => tab.id === tabId);
  if (index < 0) return '';
  const tab = tabs[index];
  if (kind === 'pane') {
    const pane = paneId && findPane(tab.root, paneId);
    if (!pane || (tab.pinned && collectPanes(tab.root).length === 1)) return '';
    return pane.sessionId;
  }
  const targets = kind === 'tab' ? [tab]
    : kind === 'close_right' ? tabs.slice(index + 1)
    : tabs.filter((other) => other.id !== tabId);
  const ids = targets.filter((target) => !target.pinned).flatMap((target) =>
    collectPanes(target.root).map((pane) => [target.id, pane.id, pane.sessionId]),
  );
  return ids.length ? JSON.stringify(ids) : '';
}

export function isArmedCloseTargetAlive(armed: ArmedCloseState, tabs: TabState[]): boolean {
  return Boolean(armed.targetKey) &&
    armed.targetKey === closeTargetKey(tabs, armed.kind, armed.tabId, armed.paneId);
}

function isProdSession(
  tab: TabState,
  paneCount: number,
  session: SessionInfo | undefined,
  hostsById: Map<string, HostRecord>,
): boolean {
  if (session?.hostId) {
    const host = hostsById.get(session.hostId);
    if (host) {
      return inferHostEnv(host) === 'prod';
    }
  }
  if (paneCount === 1 && tab.envTag === 'prod') {
    return true;
  }
  if (session && inferEnvFromText(session.title) === 'prod') {
    return true;
  }
  return tab.envTag === 'prod';
}

function formatSessionStatus(session: SessionInfo): string {
  if (session.connectionStage === 'connected') return 'connected';
  if (session.connectionStage === 'reconnecting') return 'reconnecting';
  return session.state;
}

function inspectPane(
  tab: TabState,
  pane: PaneNode,
  paneCount: number,
  sessions: Record<string, SessionInfo>,
  hostsById: Map<string, HostRecord>,
  closingEntireTab: boolean,
): ProtectedSessionSummary | null {
  const session = sessions[pane.sessionId];
  const live = isLiveSession(session);
  const isRemoteLive = live && session.kind !== 'local';
  const isProd = isProdSession(tab, paneCount, session, hostsById);
  const isPinnedTab = Boolean(tab.pinned && closingEntireTab);

  // Trigger guard when an active SSH/remote session, a prod session, or a pinned tab would close.
  if (!isRemoteLive && !(isProd && live) && !isPinnedTab) {
    return null;
  }

  const label =
    (paneCount === 1 ? tab.customTitle || tab.title : null) ||
    session?.title ||
    tab.customTitle ||
    tab.title;

  return {
    sessionId: pane.sessionId,
    label,
    status: session ? formatSessionStatus(session) : 'active',
    isProd,
    isPinnedTab,
    kind: session?.kind ?? 'local',
  };
}

export function collectProtectedSessionsForTabs(
  tabs: TabState[],
  sessions: Record<string, SessionInfo>,
  hosts: HostRecord[],
): ProtectedSessionSummary[] {
  const hostsById = new Map(hosts.map((h) => [h.id, h]));
  const items: ProtectedSessionSummary[] = [];
  for (const tab of tabs) {
    const panes = collectPanes(tab.root);
    for (const pane of panes) {
      const hit = inspectPane(tab, pane, panes.length, sessions, hostsById, true);
      if (hit) items.push(hit);
    }
  }
  return items;
}

export function collectProtectedSessionsForPane(
  ownerTab: TabState,
  paneId: string,
  sessions: Record<string, SessionInfo>,
  hosts: HostRecord[],
): ProtectedSessionSummary[] {
  const pane = findPane(ownerTab.root, paneId);
  if (!pane) return [];
  const panes = collectPanes(ownerTab.root);
  const hostsById = new Map(hosts.map((h) => [h.id, h]));
  const closingEntireTab = panes.length <= 1;
  const hit = inspectPane(ownerTab, pane, panes.length, sessions, hostsById, closingEntireTab);
  return hit ? [hit] : [];
}

export function formatProtectedSessionLine(item: ProtectedSessionSummary): string {
  const tags: string[] = [];
  if (item.isProd) tags.push('PROD');
  if (item.isPinnedTab) tags.push('PINNED');
  const tagSuffix = tags.length > 0 ? ` [${tags.join(' · ')}]` : '';
  const prefix =
    item.kind === 'ssh'
      ? 'Active SSH session'
      : item.kind !== 'local'
        ? `Active ${item.kind} session`
        : item.isPinnedTab
          ? 'Pinned tab'
          : 'Active session';
  return `${prefix}: ${item.label} (${item.status})${tagSuffix}`;
}
