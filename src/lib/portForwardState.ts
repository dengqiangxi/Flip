import type { PortForwardState } from '../types';

export function arePortForwardStatesEqual(
  a: PortForwardState | undefined,
  b: PortForwardState,
): boolean {
  if (!a) return false;
  return (
    a.ruleId === b.ruleId &&
    a.hostId === b.hostId &&
    a.ruleType === b.ruleType &&
    a.bindAddress === b.bindAddress &&
    a.boundPort === b.boundPort &&
    a.targetHost === b.targetHost &&
    a.targetPort === b.targetPort &&
    a.status === b.status &&
    a.nonLoopbackWarning === b.nonLoopbackWarning &&
    a.activeConnections === b.activeConnections &&
    a.bytesTx === b.bytesTx &&
    a.bytesRx === b.bytesRx &&
    a.error === b.error
  );
}

/**
 * Merge a list of PortForwardState snapshots into the existing state map without
 * allocating a new object reference when nothing has changed.
 */
export function mergePortForwardStates(
  prev: Record<string, PortForwardState>,
  list: PortForwardState[],
): Record<string, PortForwardState> {
  if (list.length === 0) return prev;

  let next: Record<string, PortForwardState> | null = null;
  for (const item of list) {
    const current = (next ?? prev)[item.ruleId];
    if (arePortForwardStatesEqual(current, item)) continue;
    if (!next) {
      next = { ...prev };
    }
    next[item.ruleId] = item;
  }

  return next ?? prev;
}
