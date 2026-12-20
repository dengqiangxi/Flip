import type { McpApprovalRequest } from '../types';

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
 * Append an incoming approval request to the queue while deduplicating by `requestId`.
 */
export function enqueueMcpApproval(
  queue: McpApprovalRequest[],
  incoming: McpApprovalRequest,
): McpApprovalRequest[] {
  if (queue.some((item) => item.requestId === incoming.requestId)) {
    return queue;
  }
  return [...queue, incoming];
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
