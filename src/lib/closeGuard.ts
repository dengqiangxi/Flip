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

function isSessionLive(session: SessionInfo | undefined): session is SessionInfo {
  if (!session) return false;
  return session.state !== 'exited' && session.state !== 'failed' && session.state !== 'closed';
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
  const live = isSessionLive(session);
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
