import { describe, expect, it } from 'vitest';
import type { McpApprovalRequest } from '../types';
import {
  applyApprovalSnapshot,
  computeApprovalRemainingMs,
  computeApprovalRemainingSecs,
  enqueueMcpApproval,
  isBatchApprovableApproval,
  pruneExpiredMcpApprovals,
  removeMcpApprovalById,
  shouldSurfaceApprovalModal,
} from './mcpApproval';

function makeReq(id: string, timeoutSecs: number, expiresAtMs?: number): McpApprovalRequest {
  return {
    requestId: id,
    timeoutSecs,
    expiresAtMs,
    detail: {
      kind: 'toolConfirm',
      clientId: 'client-1',
      clientName: 'codex',
      tool: 'run_command',
      targetLabel: 'prod-01',
      sessionId: 'sess-1',
      summary: 'uptime',
      dangerous: false,
      hasMetacharacters: false,
      canAllowSessionPrefix: false,
      suggestedPrefix: null,
    },
  };
}

describe('mcpApproval helpers', () => {
  it('computes remaining countdown from backend expiresAtMs instead of restarting on display', () => {
    const t0 = 1_760_000_000_000;
    const reqA = makeReq('req-a', 60, t0 + 60_000);
    const reqB = makeReq('req-b', 60, t0 + 60_000);
    const reqC = makeReq('req-c', 60, t0 + 60_000);

    // At t0: A starts at 60s
    expect(computeApprovalRemainingSecs(reqA, t0)).toBe(60);
    // At t0 + 30s: B becomes head of queue and reflects actual 30s remaining
    expect(computeApprovalRemainingSecs(reqB, t0 + 30_000)).toBe(30);
    // At t0 + 55s: C becomes head of queue and reflects actual 5s remaining
    expect(computeApprovalRemainingSecs(reqC, t0 + 55_000)).toBe(5);
    // Past deadline: clamps to 0s and 0ms
    expect(computeApprovalRemainingSecs(reqC, t0 + 61_000)).toBe(0);
    expect(computeApprovalRemainingMs(reqC, t0 + 61_000)).toBe(0);
  });

  it('falls back to timeoutSecs when expiresAtMs is absent', () => {
    const legacyReq = makeReq('req-legacy', 45, undefined);
    expect(computeApprovalRemainingSecs(legacyReq, 1_760_000_000_000)).toBe(45);
    expect(computeApprovalRemainingMs(legacyReq, 1_760_000_000_000)).toBe(45_000);
  });

  it('deduplicates enqueued requests and removes resolved requests cleanly', () => {
    const t0 = 1_760_000_000_000;
    const reqA = makeReq('req-a', 60, t0 + 60_000);
    const reqB = makeReq('req-b', 60, t0 + 60_000);

    let queue: McpApprovalRequest[] = [];
    queue = enqueueMcpApproval(queue, reqA);
    queue = enqueueMcpApproval(queue, reqA);
    queue = enqueueMcpApproval(queue, reqB);
    expect(queue.map((r) => r.requestId)).toEqual(['req-a', 'req-b']);

    queue = removeMcpApprovalById(queue, 'req-a');
    expect(queue.map((r) => r.requestId)).toEqual(['req-b']);

    // Removing an already-removed id is a no-op returning same reference
    const same = removeMcpApprovalById(queue, 'req-a');
    expect(same).toBe(queue);
  });

  it('prunes requests expired beyond grace window while keeping active and legacy items', () => {
    const t0 = 1_760_000_000_000;
    const expired = makeReq('req-old', 60, t0 - 2_000);
    const inGrace = makeReq('req-grace', 60, t0 - 500);
    const active = makeReq('req-live', 60, t0 + 15_000);
    const legacy = makeReq('req-legacy', 60, undefined);

    const pruned = pruneExpiredMcpApprovals([expired, inGrace, active, legacy], t0, 1_500);
    expect(pruned.map((r) => r.requestId)).toEqual(['req-grace', 'req-live', 'req-legacy']);
  });

  it('orders queue by backend queueSeq and ignores stale snapshots', () => {
    const r3 = { ...makeReq('req-3', 60), queueSeq: 3, snapshotVersion: 3 };
    const r1 = { ...makeReq('req-1', 60), queueSeq: 1, snapshotVersion: 1 };
    const r2 = { ...makeReq('req-2', 60), queueSeq: 2, snapshotVersion: 2 };

    const applied = applyApprovalSnapshot(2, [r2], { snapshotVersion: 5, items: [r3, r1] });
    expect(applied.version).toBe(5);
    expect(applied.queue.map((r) => r.requestId)).toEqual(['req-1', 'req-3']);

    // Stale snapshotVersion (4 < 5) must be ignored
    const stale = applyApprovalSnapshot(applied.version, applied.queue, {
      snapshotVersion: 4,
      items: [r2],
    });
    expect(stale.version).toBe(5);
    expect(stale.queue.map((r) => r.requestId)).toEqual(['req-1', 'req-3']);
  });

  it('applies hybrid, non_invasive, and modal presentation rules accurately', () => {
    const highReq = { ...makeReq('req-high', 60), priority: 'high' as const };
    const normalReq = { ...makeReq('req-norm', 60), priority: 'normal' as const };

    expect(shouldSurfaceApprovalModal(highReq, 'hybrid')).toBe(true);
    expect(shouldSurfaceApprovalModal(normalReq, 'hybrid')).toBe(false);
    expect(shouldSurfaceApprovalModal(highReq, 'non_invasive')).toBe(false);
    expect(shouldSurfaceApprovalModal(normalReq, 'non_invasive')).toBe(false);
    expect(shouldSurfaceApprovalModal(normalReq, 'modal')).toBe(true);
  });

  it('restricts batch/quick approval strictly to normal non-PROD non-dangerous toolConfirm requests', () => {
    const baseNormal: McpApprovalRequest = {
      ...makeReq('req-norm', 60),
      priority: 'normal',
      detail: {
        kind: 'toolConfirm',
        clientId: 'client-1',
        clientName: 'codex',
        tool: 'run_command',
        targetLabel: 'dev-01',
        sessionId: 'sess-1',
        summary: 'ls -la',
        dangerous: false,
        hasMetacharacters: false,
        canAllowSessionPrefix: true,
        suggestedPrefix: 'ls',
        isProdTarget: false,
      },
    };
    expect(isBatchApprovableApproval(baseNormal)).toBe(true);
    expect(isBatchApprovableApproval({ ...baseNormal, priority: 'high' })).toBe(false);
    expect(isBatchApprovableApproval({ ...baseNormal, priority: undefined })).toBe(false);
    expect(
      isBatchApprovableApproval({
        ...baseNormal,
        detail: { ...baseNormal.detail, isProdTarget: true } as McpApprovalRequest['detail'],
      }),
    ).toBe(false);
    expect(
      isBatchApprovableApproval({
        ...baseNormal,
        detail: { ...baseNormal.detail, dangerous: true } as McpApprovalRequest['detail'],
      }),
    ).toBe(false);
    expect(
      isBatchApprovableApproval({
        ...baseNormal,
        detail: {
          kind: 'clientAuthorize',
          caller: {
            clientName: 'new-client',
            clientVersion: '1.0.0',
            transport: 'stdio',
            executablePath: null,
            ancestorChain: [],
            origin: null,
            fingerprint: 'fp-1',
          },
          requestedTool: 'list_hosts',
          requiredScope: 'hosts:read',
          suggestedScopes: ['hosts:read'],
        },
      }),
    ).toBe(false);
  });
});
