import type {
  McpApprovalPresentation,
  McpApprovalRequest,
  PendingApprovalSnapshot,
} from '../types';

export const DEFAULT_APPROVAL_EXPIRE_FALLBACK_GRACE_MS = 1500;

/**
 * Compute remaining approval seconds from backend's absolute `expiresAtMs` deadline.
 * Falls back to `timeoutSecs` only if `expiresAtMs` is absent or invalid.
 */
export function computeApprovalRemainingSecs(
  request: Pick<McpApprovalRequest, 'timeoutSecs' | 'expiresAtMs'>,
  nowMs = Date.now(),
): number {
  if (typeof request.expiresAtMs === 'number' && Number.isFinite(request.expiresAtMs) && request.expiresAtMs > 0) {
    const remainingMs = request.expiresAtMs - nowMs;
    return remainingMs > 0 ? Math.ceil(remainingMs / 1000) : 0;
  }
  return Math.max(0, Math.ceil(request.timeoutSecs));
}

/**
 * Compute remaining milliseconds until the backend deadline, or null if no absolute deadline exists.
 */
export function computeApprovalRemainingMs(
  request: Pick<McpApprovalRequest, 'timeoutSecs' | 'expiresAtMs'>,
  nowMs = Date.now(),
): number {
  if (typeof request.expiresAtMs === 'number' && Number.isFinite(request.expiresAtMs) && request.expiresAtMs > 0) {
    return Math.max(0, request.expiresAtMs - nowMs);
  }
  return Math.max(0, request.timeoutSecs * 1000);
}

/**
 * Sort pending approval requests deterministically by backend monotonic `queueSeq` (P2-1).
 */
export function sortMcpApprovals(queue: McpApprovalRequest[]): McpApprovalRequest[] {
  return [...queue].sort((a, b) => (a.queueSeq ?? 0) - (b.queueSeq ?? 0));
}

/**
 * Append an incoming approval request to the queue while deduplicating by `requestId`
 * and preserving deterministic `queueSeq` ordering.
 */
export function enqueueMcpApproval(
  queue: McpApprovalRequest[],
  incoming: McpApprovalRequest,
): McpApprovalRequest[] {
  if (queue.some((item) => item.requestId === incoming.requestId)) {
    return queue;
  }
  return sortMcpApprovals([...queue, incoming]);
}

/**
 * Replace queue from an authoritative backend snapshot if `snapshotVersion >= localVersion`.
 */
export function applyApprovalSnapshot(
  localVersion: number,
  currentQueue: McpApprovalRequest[],
  snapshot: PendingApprovalSnapshot,
): { version: number; queue: McpApprovalRequest[] } {
  if (snapshot.snapshotVersion < localVersion) {
    return { version: localVersion, queue: currentQueue };
  }
  return {
    version: snapshot.snapshotVersion,
    queue: sortMcpApprovals(snapshot.items),
  };
}

/**
 * Decide whether an incoming/queued approval request should auto-surface as a top modal
 * under the configured `approvalPresentation` mode (v0.5.0 D1).
 */
export function shouldSurfaceApprovalModal(
  request: McpApprovalRequest,
  presentation: McpApprovalPresentation = 'hybrid',
): boolean {
  if (presentation === 'modal') return true;
  if (presentation === 'non_invasive') return false;
  // Hybrid default: only High-priority requests (PROD, unknown-env batch mutations, dangerous, first auth)
  if (request.priority === 'high') return true;
  if (request.priority === 'normal') return false;
  // Defensive fallback if priority omitted
  if (request.detail.kind === 'clientAuthorize') return true;
  return Boolean(request.detail.isProdTarget || request.detail.dangerous);
}

/**
 * Remove a resolved/expired approval from the queue by `requestId`.
 */
export function removeMcpApprovalById(
  queue: McpApprovalRequest[],
  requestId: string,
): McpApprovalRequest[] {
  if (!queue.some((item) => item.requestId === requestId)) {
    return queue;
  }
  return queue.filter((item) => item.requestId !== requestId);
}

/**
 * Whether a pending approval request is eligible for one-click drawer approval or batch approval.
 * Mirrors backend `is_batch_approvable_request`: only routine (`normal`) non-PROD, non-dangerous
 * `toolConfirm` requests qualify; `clientAuthorize`, PROD, dangerous, and high-priority items
 * must always be reviewed individually in the full modal.
 */
export function isBatchApprovableApproval(request: McpApprovalRequest): boolean {
  if (request.priority !== 'normal') return false;
  if (request.detail.kind !== 'toolConfirm') return false;
  return !request.detail.isProdTarget && !request.detail.dangerous;
}

/**
 * Drop requests whose absolute backend deadline has passed beyond `graceMs` (defensive local fallback
 * if a resolution event was missed).
 */
export function pruneExpiredMcpApprovals(
  queue: McpApprovalRequest[],
  nowMs = Date.now(),
  graceMs = DEFAULT_APPROVAL_EXPIRE_FALLBACK_GRACE_MS,
): McpApprovalRequest[] {
  return queue.filter((item) => {
    if (typeof item.expiresAtMs !== 'number' || !Number.isFinite(item.expiresAtMs) || item.expiresAtMs <= 0) {
      return true;
    }
    return nowMs < item.expiresAtMs + graceMs;
  });
}
