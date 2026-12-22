import { collectPanes, findPane } from '../state/workspace';
import type { SessionInfo, TabState } from '../types';

export type ArmedCloseKind = 'tab' | 'pane' | 'close_others' | 'close_right';

export interface ArmedCloseState {
  kind: ArmedCloseKind;
  tabId: string;
  paneId?: string;
  message: string;
  expiresAt: number;
}

export const CLOSE_CONFIRM_TIMEOUT_MS = 4000;

export function isLiveSession(info: SessionInfo | undefined): boolean {
  if (!info) return false;
  return info.state !== 'exited' && info.state !== 'closed' && info.state !== 'failed';
}

export function isActiveSshSession(info: SessionInfo | undefined): boolean {
  return Boolean(info && info.kind === 'ssh' && isLiveSession(info));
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
  kind: ArmedCloseKind,
  tabId: string,
  paneId?: string,
  nowMs: number = Date.now(),
): boolean {
  if (!armed) return false;
  if (nowMs >= armed.expiresAt) return false;
  if (armed.kind !== kind || armed.tabId !== tabId) return false;
  if (kind === 'pane' && armed.paneId !== paneId) return false;
  return true;
}

export function isArmedCloseTargetAlive(
  armed: ArmedCloseState | null,
  tabs: TabState[],
): boolean {
  if (!armed) return false;
  const tab = tabs.find((tb) => tb.id === armed.tabId);
  if (!tab) return false;
  if (armed.kind === 'pane' && armed.paneId) {
    return Boolean(findPane(tab.root, armed.paneId));
  }
  return true;
}
