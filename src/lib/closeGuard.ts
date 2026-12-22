import { collectPanes, findPane } from '../state/workspace';
import type { SessionInfo, TabState } from '../types';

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

export function isLiveSession(info: SessionInfo | undefined): boolean {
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
