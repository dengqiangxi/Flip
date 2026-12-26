import type { HostRecord, SessionInfo } from '../types';

export interface BroadcastPaneRef {
  id: string;
  sessionId: string;
}

export interface BroadcastTypingPlan {
  liveTargetSessionIds: string[];
  targetPaneIds: string[];
  skippedReadonlyCount: number;
  skippedPrivateCount: number;
  hasProdTarget: boolean;
}

export function resolveBroadcastTypingPlan(opts: {
  panes: BroadcastPaneRef[];
  sourcePaneId: string;
  mode: 'off' | 'all' | 'selected';
  selectedPaneIds?: string[];
  sessions: Record<string, SessionInfo>;
  hosts: HostRecord[];
}): BroadcastTypingPlan {
  const { panes, sourcePaneId, mode, selectedPaneIds = [], sessions, hosts } = opts;
  const hostById = new Map<string, HostRecord>();
  for (const h of hosts) hostById.set(h.id, h);

  const candidates =
    mode === 'all'
      ? panes
      : mode === 'selected'
        ? panes.filter((p) => selectedPaneIds.includes(p.id))
        : panes.filter((p) => p.id === sourcePaneId);

  const sourcePane = panes.find((p) => p.id === sourcePaneId) ?? candidates[0];
  const sourcePrivate = sourcePane ? Boolean(sessions[sourcePane.sessionId]?.privateMode) : false;

  const liveTargetSessionIds: string[] = [];
  const targetPaneIds: string[] = [];
  let skippedReadonlyCount = 0;
  let skippedPrivateCount = 0;
  let hasProdTarget = false;

  for (const pane of candidates) {
    const sess = sessions[pane.sessionId];
    const st = sess?.state;
    if (st === 'exited' || st === 'failed' || st === 'closed') continue;

    if (mode !== 'off') {
      const host = sess?.hostId ? hostById.get(sess.hostId) : undefined;
      if (
        host?.effectiveProtectionMode === 'strict_readonly' ||
        host?.protectionMode === 'strict_readonly'
      ) {
        skippedReadonlyCount += 1;
        continue;
      }
      if (Boolean(sess?.privateMode) !== sourcePrivate) {
        skippedPrivateCount += 1;
        continue;
      }
      if (host && (host.effectiveEnvironment ?? host.environment) === 'prod') {
        hasProdTarget = true;
      }
    }

    liveTargetSessionIds.push(pane.sessionId);
    targetPaneIds.push(pane.id);
  }

  return {
    liveTargetSessionIds,
    targetPaneIds,
    skippedReadonlyCount,
    skippedPrivateCount,
    hasProdTarget,
  };
}
