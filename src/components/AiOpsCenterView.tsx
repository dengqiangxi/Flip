import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  FileDiff,
  RefreshCw,
  RotateCcw,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import type {
  HostRecord,
  InteractiveSessionLease,
  ManualRollbackReport,
  McpApprovalDecision,
  McpApprovalRequest,
  McpAuditLogRecord,
  PendingVerifyRecord,
  RollbackBatchSummary,
  RuntimeDiffRecord,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { Dialog } from './ui/Dialog';
import {
  clusterListMcpPendingVerifies,
  clusterListMcpRollbacks,
  clusterTakeoverMcpRollback,
  clusterVerifyMcpUnknownPatch,
  mcpClearAuditLogs,
  mcpGetRuntimeDiff,
  mcpListAuditLogs,
  mcpListInteractiveLeases,
  mcpRevokeInteractiveLease,
} from '../lib/ipc';
import { computeApprovalRemainingSecs, isBatchApprovableApproval } from '../lib/mcpApproval';
import { useArmedAction } from '../lib/actionGuard';
import { RichDiffViewer } from './RichDiffViewer';

interface AiOpsCenterViewProps {
  isActive?: boolean;
  pendingQueue: McpApprovalRequest[];
  hosts: HostRecord[];
  t: (key: I18nKey) => string;
  onInspectApproval: (requestId: string) => void;
  onRespondApproval: (requestId: string, decision: McpApprovalDecision) => Promise<void>;
  onApproveBatch?: (requestIds: string[]) => Promise<void>;
  onDenyAllApprovals: () => Promise<void>;
  onOpenMcpSettings: () => void;
  onToast: (msg: string, tone?: 'info' | 'ok' | 'warn' | 'danger') => void;
}

type AiOpsTab = 'queue' | 'timeline' | 'rollbacks';

function formatEpochSec(ts: string): string {
  const n = Number(ts);
  if (!Number.isFinite(n) || n <= 0) return ts;
  return new Date(n * 1000).toLocaleString();
}

function outcomeTone(outcome?: string): string {
  switch (outcome) {
    case 'succeeded':
      return 'text-ok';
    case 'partial_failure':
    case 'outcome_unknown':
    case 'pending_verify':
    case 'timed_out':
      return 'text-warn';
    case 'rollback_failed':
    case 'failed':
    case 'denied':
      return 'text-danger';
    default:
      return '';
  }
}

export const AiOpsCenterView: React.FC<AiOpsCenterViewProps> = ({
  isActive = true,
  pendingQueue,
  hosts,
  t,
  onInspectApproval,
  onRespondApproval,
  onApproveBatch,
  onDenyAllApprovals,
  onOpenMcpSettings,
  onToast,
}) => {
  const [tab, setTab] = useState<AiOpsTab>(pendingQueue.length > 0 ? 'queue' : 'timeline');
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [loading, setLoading] = useState(false);

  // Activity Timeline state
  const [auditLogs, setAuditLogs] = useState<McpAuditLogRecord[]>([]);
  const [actorFilter, setActorFilter] = useState<string>('all');
  const [outcomeFilter, setOutcomeFilter] = useState<string>('all');
  const [envFilter, setEnvFilter] = useState<string>('all');
  const [searchText, setSearchText] = useState<string>('');

  // Runtime Diff modal state
  const [activeDiff, setActiveDiff] = useState<RuntimeDiffRecord | null>(null);
  const [diffLoadingId, setDiffLoadingId] = useState<string | null>(null);

  // MCP Rollbacks & Pending Verifies state
  const [mcpRollbacks, setMcpRollbacks] = useState<RollbackBatchSummary[]>([]);
  const [mcpVerifies, setMcpVerifies] = useState<PendingVerifyRecord[]>([]);
  const [takeoverTarget, setTakeoverTarget] = useState<RollbackBatchSummary | null>(null);
  const [takeoverProtectedAck, setTakeoverProtectedAck] = useState(false);
  const [takeoverTofu, setTakeoverTofu] = useState(false);
  const [takeoverBusy, setTakeoverBusy] = useState(false);
  const [lastRollbackReport, setLastRollbackReport] = useState<ManualRollbackReport | null>(null);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [batchAction, setBatchAction] = useState<'approve' | 'deny' | null>(null);
  const denyingAll = batchAction !== null;
  const [busyIds, setBusyIds] = useState<Record<string, 'approve' | 'deny'>>({});
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [interactiveLeases, setInteractiveLeases] = useState<InteractiveSessionLease[]>([]);
  const [revokingLeaseKey, setRevokingLeaseKey] = useState<string | null>(null);

  const eligibleIds = useMemo(
    () => pendingQueue.filter(isBatchApprovableApproval).map((r) => r.requestId),
    [pendingQueue],
  );
  const eligibleIdSet = useMemo(() => new Set(eligibleIds), [eligibleIds]);
  const selectedEligibleIds = useMemo(
    () => eligibleIds.filter((id) => selectedIds.has(id)),
    [eligibleIds, selectedIds],
  );
  const allEligibleSelected =
    eligibleIds.length > 0 && selectedEligibleIds.length === eligibleIds.length;

  useEffect(() => {
    setSelectedIds((prev) => {
      if (prev.size === 0) return prev;
      const next = new Set<string>();
      for (const id of prev) {
        if (eligibleIdSet.has(id)) next.add(id);
      }
      return next.size === prev.size ? prev : next;
    });
  }, [eligibleIdSet]);

  const toggleSelected = (requestId: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(requestId)) next.delete(requestId);
      else next.add(requestId);
      return next;
    });
  };

  const runBatchApprove = async (ids: string[]) => {
    if (!onApproveBatch || denyingAll || ids.length === 0) return;
    setBatchAction('approve');
    try {
      await onApproveBatch(ids);
      setSelectedIds((prev) => {
        if (prev.size === 0) return prev;
        const next = new Set(prev);
        for (const id of ids) next.delete(id);
        return next;
      });
    } finally {
      setBatchAction(null);
    }
  };

  const runSingleRespond = async (
    requestId: string,
    mode: 'approve' | 'deny',
    decision: McpApprovalDecision,
  ) => {
    if (denyingAll || busyIds[requestId]) return;
    setBusyIds((prev) => ({ ...prev, [requestId]: mode }));
    try {
      await onRespondApproval(requestId, decision);
    } finally {
      setBusyIds((prev) => {
        if (!(requestId in prev)) return prev;
        const next = { ...prev };
        delete next[requestId];
        return next;
      });
    }
  };

  const refreshData = useCallback(async () => {
    setLoading(true);
    try {
      const [logs, rollbacks, verifies, leases] = await Promise.all([
        mcpListAuditLogs(200, {
          limit: 200,
          actorKind: actorFilter === 'all' ? null : actorFilter,
          executionOutcome: outcomeFilter === 'all' ? null : outcomeFilter,
          maxEnv: envFilter === 'all' ? null : envFilter,
          search: searchText.trim() || null,
        }),
        clusterListMcpRollbacks(),
        clusterListMcpPendingVerifies(),
        mcpListInteractiveLeases().catch(() => [] as InteractiveSessionLease[]),
      ]);
      setAuditLogs(logs);
      setMcpRollbacks(rollbacks);
      setMcpVerifies(verifies);
      setInteractiveLeases(leases);
    } catch (err) {
      onToast(String(err), 'danger');
    } finally {
      setLoading(false);
    }
  }, [actorFilter, outcomeFilter, envFilter, searchText, onToast]);

  const prevQueueLenRef = useRef<number>(pendingQueue.length);

  useEffect(() => {
    if (isActive) {
      void refreshData();
    }
  }, [isActive, refreshData]);

  useEffect(() => {
    const prevLen = prevQueueLenRef.current;
    prevQueueLenRef.current = pendingQueue.length;
    if (isActive && pendingQueue.length < prevLen) {
      void refreshData();
    }
  }, [isActive, pendingQueue.length, refreshData]);

  useEffect(() => {
    if (!activeDiff && !takeoverTarget) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        if (activeDiff) setActiveDiff(null);
        else if (takeoverTarget && !takeoverBusy) setTakeoverTarget(null);
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [activeDiff, takeoverTarget, takeoverBusy]);

  useEffect(() => {
    if (pendingQueue.length === 0 && interactiveLeases.length === 0) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 500);
    return () => window.clearInterval(id);
  }, [pendingQueue.length, interactiveLeases.length]);

  const handleRevokeLease = async (lease: InteractiveSessionLease) => {
    const key = `${lease.clientId}:${lease.sessionId}`;
    setRevokingLeaseKey(key);
    try {
      await mcpRevokeInteractiveLease(lease.clientId, lease.sessionId);
      setInteractiveLeases((prev) =>
        prev.filter((l) => !(l.clientId === lease.clientId && l.sessionId === lease.sessionId)),
      );
      onToast(t('aiOps.interactiveLeaseRevoked'), 'info');
    } catch (err) {
      onToast(String(err), 'danger');
    } finally {
      setRevokingLeaseKey(null);
    }
  };

  const handleOpenDiff = async (auditId: string) => {
    setDiffLoadingId(auditId);
    try {
      const diff = await mcpGetRuntimeDiff(auditId);
      if (!diff) {
        onToast(t('aiOps.diffExpired'), 'warn');
      } else {
        setActiveDiff(diff);
      }
    } catch (err) {
      onToast(String(err), 'danger');
    } finally {
      setDiffLoadingId(null);
    }
  };

  const handleClearTimeline = useCallback(async () => {
    try {
      await mcpClearAuditLogs();
      setAuditLogs([]);
      setActiveDiff(null);
      onToast(t('mcp.clearAudit'), 'info');
    } catch (err) {
      onToast(String(err), 'danger');
    }
  }, [onToast, t]);

  const clearAuditGuard = useArmedAction({
    timeoutMs: 4000,
    onConfirm: handleClearTimeline,
  });

  useEffect(() => {
    if (tab !== 'timeline' && clearAuditGuard.armed) {
      clearAuditGuard.disarm();
    }
  }, [tab, clearAuditGuard]);

  const protectedHostIdsForBatch = (batch: RollbackBatchSummary): string[] => {
    const byId = new Map(hosts.map((h) => [h.id, h]));
    return batch.hosts
      .filter((h) => {
        if (h.rolledBack) return false;
        const rec = byId.get(h.hostId);
        const prot = rec?.effectiveProtectionMode ?? rec?.protectionMode ?? 'standard';
        return prot === 'guarded' || prot === 'strict_readonly';
      })
      .map((h) => h.hostId);
  };

  const handleConfirmTakeoverRollback = async () => {
    if (!takeoverTarget) return;
    const protIds = protectedHostIdsForBatch(takeoverTarget);
    if (protIds.length > 0 && !takeoverProtectedAck) {
      return;
    }
    setTakeoverBusy(true);
    try {
      const rep = await clusterTakeoverMcpRollback({
        rollbackId: takeoverTarget.rollbackId,
        confirmedProtectedHostIds: protIds.length > 0 ? protIds : null,
        acceptNewHostKeys: takeoverTofu,
      });
      setLastRollbackReport(rep);
      setTakeoverTarget(null);
      setTakeoverProtectedAck(false);
      setTakeoverTofu(false);
      if (rep.conflicted > 0) {
        onToast(
          `Rollback aborted on ${rep.conflicted} host(s) due to external modification (ROLLBACK_ABORTED_CONFLICT)`,
          'danger',
        );
      } else if (rep.failed > 0 || rep.blocked > 0) {
        onToast(
          `Rollback partial: ${rep.succeeded} ok, ${rep.blocked} blocked, ${rep.failed} failed`,
          'warn',
        );
      } else {
        onToast(`Takeover rollback succeeded on ${rep.succeeded} host(s)`, 'ok');
      }
      await refreshData();
    } catch (err) {
      onToast((err as { detail?: string })?.detail || String(err), 'danger');
    } finally {
      setTakeoverBusy(false);
    }
  };

  const handleReverify = async (verifyId: string) => {
    setVerifyingId(verifyId);
    try {
      const updated = await clusterVerifyMcpUnknownPatch(verifyId);
      setMcpVerifies((prev) => prev.map((v) => (v.verifyId === verifyId ? updated : v)));
      onToast(`Re-verified: ${updated.lastCheck?.state ?? 'done'}`, 'info');
    } catch (err) {
      onToast((err as { detail?: string })?.detail || String(err), 'danger');
    } finally {
      setVerifyingId(null);
    }
  };

  const activeRollbackIds = new Set(mcpRollbacks.map((r) => r.rollbackId));

  return (
    <div className="page-container" style={{ display: 'flex', flexDirection: 'column', gap: 14, height: '100%' }}>
      <div className="page-header" style={{ flexWrap: 'wrap', gap: 10 }}>
        <div>
          <h2 className="page-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <ShieldAlert size={18} />
            {t('aiOps.title')}
          </h2>
          <p className="page-subtitle">{t('aiOps.subtitle')}</p>
        </div>
        <div className="page-header-actions" style={{ display: 'flex', gap: 8 }}>
          <button type="button" className="btn-secondary btn-sm" onClick={() => void refreshData()} disabled={loading}>
            <RefreshCw size={13} />
            <span>{loading ? '...' : 'Refresh'}</span>
          </button>
          <button type="button" className="btn-secondary btn-sm" onClick={onOpenMcpSettings}>
            <Settings size={13} />
            <span>{t('aiOps.openSettings')}</span>
          </button>
        </div>
      </div>

      {/* Summary KPI strip */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: 10 }}>
        <button
          type="button"
          className="info-card"
          onClick={() => setTab('queue')}
          style={{
            textAlign: 'left',
            cursor: 'pointer',
            borderColor: tab === 'queue' ? 'var(--ui-accent)' : undefined,
          }}
        >
          <div className="muted-text" style={{ fontSize: 11.5 }}>{t('aiOps.tabQueue')}</div>
          <div style={{ fontSize: 22, fontWeight: 700, marginTop: 2 }} className={pendingQueue.length > 0 ? 'text-danger' : ''}>
            {pendingQueue.length}
          </div>
        </button>
        <button
          type="button"
          className="info-card"
          onClick={() => setTab('timeline')}
          style={{
            textAlign: 'left',
            cursor: 'pointer',
            borderColor: tab === 'timeline' ? 'var(--ui-accent)' : undefined,
          }}
        >
          <div className="muted-text" style={{ fontSize: 11.5 }}>{t('aiOps.tabTimeline')}</div>
          <div style={{ fontSize: 22, fontWeight: 700, marginTop: 2 }}>{auditLogs.length}</div>
        </button>
        <button
          type="button"
          className="info-card"
          onClick={() => setTab('rollbacks')}
          style={{
            textAlign: 'left',
            cursor: 'pointer',
            borderColor: tab === 'rollbacks' ? 'var(--ui-accent)' : undefined,
          }}
        >
          <div className="muted-text" style={{ fontSize: 11.5 }}>{t('aiOps.tabRollbacks')}</div>
          <div style={{ fontSize: 22, fontWeight: 700, marginTop: 2 }}>
            {mcpRollbacks.length}
            {mcpVerifies.length > 0 && (
              <span className="mini-tag text-warn" style={{ marginLeft: 8, fontSize: 11 }}>
                {mcpVerifies.length} verify
              </span>
            )}
          </div>
        </button>
      </div>

      {/* Tab Switcher */}
      <div style={{ display: 'flex', gap: 6, borderBottom: '1px solid var(--ui-border)', paddingBottom: 8 }}>
        <button
          type="button"
          className={tab === 'queue' ? 'btn-primary btn-sm' : 'btn-secondary btn-sm'}
          onClick={() => setTab('queue')}
        >
          <ShieldAlert size={13} />
          <span>{t('aiOps.tabQueue')} ({pendingQueue.length})</span>
        </button>
        <button
          type="button"
          className={tab === 'timeline' ? 'btn-primary btn-sm' : 'btn-secondary btn-sm'}
          onClick={() => setTab('timeline')}
        >
          <Activity size={13} />
          <span>{t('aiOps.tabTimeline')}</span>
        </button>
        <button
          type="button"
          className={tab === 'rollbacks' ? 'btn-primary btn-sm' : 'btn-secondary btn-sm'}
          onClick={() => setTab('rollbacks')}
        >
          <RotateCcw size={13} />
          <span>{t('aiOps.tabRollbacks')} ({mcpRollbacks.length + mcpVerifies.length})</span>
        </button>
      </div>

      {/* Tab 1: Pending Queue */}
      {tab === 'queue' && (
        <div style={{ flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 10 }}>
          {interactiveLeases.filter((l) => l.expiresAtMs > nowMs).length > 0 && (
            <div className="info-card" style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: '10px 12px' }}>
              <strong style={{ fontSize: 12.5 }}>{t('aiOps.interactiveLeasesTitle')}</strong>
              {interactiveLeases
                .filter((l) => l.expiresAtMs > nowMs)
                .map((lease) => {
                  const key = `${lease.clientId}:${lease.sessionId}`;
                  const remSecs = Math.max(0, Math.ceil((lease.expiresAtMs - nowMs) / 1000));
                  const mins = Math.floor(remSecs / 60);
                  const secs = remSecs % 60;
                  const isProd = lease.targetEnvironment === 'prod';
                  return (
                    <div
                      key={key}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 8,
                        flexWrap: 'wrap',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                        <strong>{lease.clientName}</strong>
                        <span className="muted-text">→</span>
                        <code className="mono-xs">{lease.sessionLabel}</code>
                        {lease.targetEnvironment && (
                          <span className={`mini-tag ${isProd ? 'text-danger' : ''}`}>
                            {lease.targetEnvironment.toUpperCase()}
                          </span>
                        )}
                        <span className="mini-tag tabular-nums">
                          {mins}:{String(secs).padStart(2, '0')}
                        </span>
                      </div>
                      <button
                        type="button"
                        className="btn-secondary btn-xs"
                        disabled={revokingLeaseKey === key}
                        onClick={() => void handleRevokeLease(lease)}
                      >
                        {t('aiOps.interactiveLeaseRevoke')}
                      </button>
                    </div>
                  );
                })}
            </div>
          )}
          {pendingQueue.length > 0 && (
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                {onApproveBatch && eligibleIds.length > 0 && (
                  <>
                    <button
                      type="button"
                      className="btn-ghost btn-sm"
                      disabled={denyingAll}
                      onClick={() => {
                        if (allEligibleSelected) setSelectedIds(new Set());
                        else setSelectedIds(new Set(eligibleIds));
                      }}
                    >
                      {allEligibleSelected ? t('aiOps.clearSelection') : t('aiOps.selectAllEligible')}
                    </button>
                    {selectedEligibleIds.length > 0 && (
                      <button
                        type="button"
                        className="btn-primary btn-sm"
                        disabled={denyingAll}
                        onClick={() => void runBatchApprove(selectedEligibleIds)}
                      >
                        {batchAction === 'approve'
                          ? t('aiOps.approving')
                          : `${t('aiOps.approveSelected')} (${selectedEligibleIds.length})`}
                      </button>
                    )}
                    <button
                      type="button"
                      className={selectedEligibleIds.length > 0 ? 'btn-secondary btn-sm' : 'btn-primary btn-sm'}
                      disabled={denyingAll}
                      onClick={() => void runBatchApprove(eligibleIds)}
                    >
                      {batchAction === 'approve'
                        ? t('aiOps.approving')
                        : `${t('aiOps.approveAllNormal')} (${eligibleIds.length})`}
                    </button>
                  </>
                )}
              </div>
              <button
                type="button"
                className="btn-danger btn-sm"
                disabled={denyingAll}
                onClick={async () => {
                  if (denyingAll) return;
                  setBatchAction('deny');
                  try {
                    await onDenyAllApprovals();
                  } finally {
                    setBatchAction(null);
                  }
                }}
              >
                {batchAction === 'deny'
                  ? t('aiOps.denying')
                  : `${t('aiOps.denyAll')} (${pendingQueue.length})`}
              </button>
            </div>
          )}
          {pendingQueue.length === 0 ? (
            <div className="info-card muted-text" style={{ textAlign: 'center', padding: 36 }}>
              {t('aiOps.drawerEmpty')}
            </div>
          ) : (
            pendingQueue.map((req) => {
              const remSecs = computeApprovalRemainingSecs(req, nowMs);
              const isHigh = req.priority === 'high';
              const canQuickApprove = isBatchApprovableApproval(req);
              const isSelected = canQuickApprove && selectedIds.has(req.requestId);
              const rowBusy = busyIds[req.requestId];
              const detail = req.detail;
              const targetEnv =
                detail.kind === 'toolConfirm' ? (detail.targetEnvironment ?? null) : null;
              const hasMeta = detail.kind === 'toolConfirm' && detail.hasMetacharacters;
              const cardTitle =
                detail.kind === 'clientAuthorize'
                  ? `${detail.caller.clientName} · ${t('mcp.approveClientTitle')}`
                  : `${detail.clientName} · ${detail.tool}`;
              return (
                <div
                  key={req.requestId}
                  className="info-card"
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 8,
                    borderColor: isHigh
                      ? 'color-mix(in srgb, var(--ui-danger) 55%, var(--ui-border))'
                      : isSelected
                        ? 'var(--ui-accent)'
                        : undefined,
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                      {canQuickApprove && (
                        <input
                          type="checkbox"
                          checked={isSelected}
                          disabled={denyingAll || Boolean(rowBusy)}
                          aria-label={`${t('aiOps.approveSelected')}: #${req.queueSeq ?? '-'} ${cardTitle}`}
                          onChange={() => toggleSelected(req.requestId)}
                        />
                      )}
                      <span className={`mini-tag ${isHigh ? 'text-danger' : ''}`}>
                        #{req.queueSeq ?? '-'} {isHigh ? t('aiOps.priorityHigh') : t('aiOps.priorityNormal')}
                      </span>
                      <strong>{cardTitle}</strong>
                      {targetEnv && (
                        <span className={`mini-tag ${targetEnv === 'prod' ? 'text-danger' : ''}`}>
                          {targetEnv.toUpperCase()}
                        </span>
                      )}
                      {hasMeta && (
                        <span className="mini-tag text-warn">{t('aiOps.shellMetaTag')}</span>
                      )}
                    </div>
                    <span className="mono-xs muted-text tabular-nums">{remSecs}s</span>
                  </div>
                  <div className="muted-text" style={{ fontSize: 12 }}>
                    {detail.kind === 'clientAuthorize'
                      ? `${detail.requestedTool} · scope: ${detail.requiredScope}`
                      : detail.targetLabel}
                  </div>
                  <pre className="snippet-preview mono-xs" style={{ margin: 0, maxHeight: 110, overflow: 'auto' }}>
                    {detail.kind === 'clientAuthorize' ? detail.caller.fingerprint : detail.summary}
                  </pre>
                  <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                    <button
                      type="button"
                      className="btn-secondary btn-sm"
                      disabled={denyingAll || Boolean(rowBusy)}
                      onClick={() =>
                        void runSingleRespond(req.requestId, 'deny', {
                          approved: false,
                          grantedScopes: [],
                          allowSessionPrefix: null,
                        })
                      }
                    >
                      {rowBusy === 'deny' ? t('aiOps.denying') : t('aiOps.quickDeny')}
                    </button>
                    <button
                      type="button"
                      className={canQuickApprove ? 'btn-secondary btn-sm' : isHigh ? 'btn-danger btn-sm' : 'btn-primary btn-sm'}
                      disabled={denyingAll || Boolean(rowBusy)}
                      onClick={() => onInspectApproval(req.requestId)}
                    >
                      {t('aiOps.reviewNow')}
                    </button>
                    {canQuickApprove && (
                      <button
                        type="button"
                        className="btn-primary btn-sm"
                        disabled={denyingAll || Boolean(rowBusy)}
                        onClick={() =>
                          void runSingleRespond(req.requestId, 'approve', {
                            approved: true,
                            grantedScopes: [],
                            allowSessionPrefix: null,
                            trustClientForRun: false,
                          })
                        }
                      >
                        {rowBusy === 'approve' ? t('aiOps.approving') : t('aiOps.quickApprove')}
                      </button>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>
      )}

      {/* Tab 2: Activity Timeline */}
      {tab === 'timeline' && (
        <div style={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
            <select className="ui-select" aria-label={t('aiOps.filterActor')} style={{ width: 'auto' }} value={actorFilter} onChange={(e) => setActorFilter(e.target.value)}>
              <option value="all">{t('aiOps.filterActor')}: All</option>
              <option value="mcp">MCP Agent</option>
              <option value="builtin_ai">Built-in AI</option>
              <option value="human_takeover">Human Takeover</option>
            </select>
            <select className="ui-select" aria-label={t('aiOps.filterOutcome')} style={{ width: 'auto' }} value={outcomeFilter} onChange={(e) => setOutcomeFilter(e.target.value)}>
              <option value="all">{t('aiOps.filterOutcome')}: All</option>
              <option value="succeeded">succeeded</option>
              <option value="partial_failure">partial_failure</option>
              <option value="outcome_unknown">outcome_unknown</option>
              <option value="pending_verify">pending_verify</option>
              <option value="rollback_failed">rollback_failed</option>
              <option value="failed">failed</option>
              <option value="denied">denied</option>
              <option value="timed_out">timed_out</option>
            </select>
            <select className="ui-select" aria-label={t('aiOps.filterEnv')} style={{ width: 'auto' }} value={envFilter} onChange={(e) => setEnvFilter(e.target.value)}>
              <option value="all">{t('aiOps.filterEnv')}: All</option>
              <option value="prod">PROD</option>
              <option value="staging">STAGING</option>
              <option value="dev">DEV</option>
              <option value="unknown">UNKNOWN</option>
            </select>
            <input
              className="input"
              aria-label={t('aiOps.searchPlaceholder')}
              style={{ flex: 1, minWidth: 180 }}
              placeholder={t('aiOps.searchPlaceholder')}
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
            />
            <button
              type="button"
              className={clearAuditGuard.armed ? 'btn-danger btn-sm' : 'btn-secondary btn-sm'}
              disabled={clearAuditGuard.busy}
              onClick={() => void clearAuditGuard.trigger()}
              onBlur={() => clearAuditGuard.disarm()}
            >
              {clearAuditGuard.busy ? <RefreshCw size={13} className="spin" /> : <Trash2 size={13} />}
              <span>
                {clearAuditGuard.busy
                  ? t('aiOps.clearingAudit')
                  : clearAuditGuard.armed
                    ? t('aiOps.confirmClearAudit')
                    : t('mcp.clearAudit')}
              </span>
            </button>
          </div>

          <div style={{ flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 8 }}>
            {auditLogs.length === 0 ? (
              <div className="info-card muted-text" style={{ textAlign: 'center', padding: 32 }}>
                {t('aiOps.noTimeline')}
              </div>
            ) : (
              auditLogs.map((row) => {
                const outcome = row.executionOutcome || row.resultStatus;
                const rbBatch = row.rollbackId && activeRollbackIds.has(row.rollbackId)
                  ? mcpRollbacks.find((b) => b.rollbackId === row.rollbackId) ?? null
                  : null;
                return (
                  <div key={row.id} className="info-card" style={{ display: 'flex', flexDirection: 'column', gap: 6, padding: '10px 12px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                        <span className="mini-tag">{row.actorKind ?? 'mcp'}</span>
                        <strong>{row.clientName || row.clientId}</strong>
                        <code className="mono-xs">{row.tool}</code>
                        {row.maxEnv && (
                          <span className={`mini-tag ${row.maxEnv === 'prod' ? 'text-danger' : ''}`}>
                            {row.maxEnv.toUpperCase()}
                          </span>
                        )}
                        <span className={`mini-tag ${outcomeTone(outcome)}`}>{outcome}</span>
                        {row.approvalOutcome && (
                          <span className="mini-tag">approval:{row.approvalOutcome}</span>
                        )}
                        {row.privateSession && <span className="mini-tag">PRIVATE</span>}
                      </div>
                      <div className="mono-xs muted-text" style={{ display: 'flex', gap: 8 }}>
                        {typeof row.durationMs === 'number' && <span>{row.durationMs}ms</span>}
                        <span>{formatEpochSec(row.ts)}</span>
                      </div>
                    </div>

                    {row.targetHosts && row.targetHosts.length > 0 && (
                      <div className="muted-text" style={{ fontSize: 11.5 }}>
                        Hosts: <code className="mono-xs">{row.targetHosts.join(', ')}</code>
                      </div>
                    )}

                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                      <code className="mono-xs muted-text" style={{ wordBreak: 'break-all', flex: 1 }}>
                        {row.paramsSummary}
                      </code>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        {row.changeStats && (
                          <span className="mono-xs">
                            <span className="text-ok">+{row.changeStats.addedLines}</span> /{' '}
                            <span className="text-danger">-{row.changeStats.removedLines}</span>
                          </span>
                        )}
                        {(row.failedHostCount ?? 0) > 0 && (
                          <span className="mini-tag text-danger">failed:{row.failedHostCount}</span>
                        )}
                        {(row.unknownHostCount ?? 0) > 0 && (
                          <span className="mini-tag text-warn">unknown:{row.unknownHostCount}</span>
                        )}
                        {(row.pendingVerifyCount ?? 0) > 0 && (
                          <span className="mini-tag text-warn">verify:{row.pendingVerifyCount}</span>
                        )}
                        {row.hasRuntimeDiff && (
                          <button
                            type="button"
                            className="btn-secondary btn-xs"
                            disabled={diffLoadingId === row.id}
                            onClick={() => void handleOpenDiff(row.id)}
                          >
                            <FileDiff size={12} />
                            <span>{t('aiOps.viewDiff')}</span>
                          </button>
                        )}
                        {rbBatch && rbBatch.remainingRollbackableCount > 0 && (
                          <button
                            type="button"
                            className="btn-danger btn-xs"
                            onClick={() => {
                              setTakeoverProtectedAck(false);
                              setTakeoverTofu(false);
                              setTakeoverTarget(rbBatch);
                            }}
                          >
                            <RotateCcw size={12} />
                            <span>{t('aiOps.takeoverRollback')}</span>
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* Tab 3: MCP Rollbacks & Pending Verifies */}
      {tab === 'rollbacks' && (
        <div style={{ flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 14 }}>
          {lastRollbackReport && (
            <div className="info-card" style={{ borderColor: lastRollbackReport.conflicted > 0 ? 'var(--ui-danger)' : 'var(--ui-ok)' }}>
              <strong>
                Rollback Result ({lastRollbackReport.remotePath}): {lastRollbackReport.succeeded} ok ·{' '}
                {lastRollbackReport.conflicted} conflicted · {lastRollbackReport.blocked} blocked ·{' '}
                {lastRollbackReport.failed} failed
              </strong>
              <div style={{ marginTop: 6, display: 'flex', flexDirection: 'column', gap: 4 }}>
                {lastRollbackReport.results.map((r) => (
                  <div key={r.hostId} className="mono-xs">
                    {r.hostLabel}: <strong>{r.status}</strong> {r.error ? `— ${r.error}` : ''}
                  </div>
                ))}
              </div>
            </div>
          )}

          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {mcpRollbacks.length === 0 ? (
              <div className="info-card muted-text" style={{ textAlign: 'center', padding: 28 }}>
                {t('aiOps.noRollbacks')}
              </div>
            ) : (
              mcpRollbacks.map((batch) => {
                const origin =
                  batch.initiatedBy?.kind === 'mcp'
                    ? `${batch.initiatedBy.clientName} (${batch.initiatedBy.clientId.slice(0, 8)})`
                    : batch.ownerWindow;
                return (
                  <div key={batch.rollbackId} className="info-card" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                        <span className="mini-tag">MCP: {origin}</span>
                        <code className="mono-sm">{batch.remotePath}</code>
                        <span className="mini-tag">
                          {batch.remainingRollbackableCount}/{batch.hostCount} rollbackable
                        </span>
                      </div>
                      <button
                        type="button"
                        className="btn-danger btn-sm"
                        disabled={batch.remainingRollbackableCount === 0}
                        onClick={() => {
                          setTakeoverProtectedAck(false);
                          setTakeoverTofu(false);
                          setTakeoverTarget(batch);
                        }}
                      >
                        <RotateCcw size={13} />
                        <span>{t('aiOps.takeoverRollback')}</span>
                      </button>
                    </div>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                      {batch.hosts.map((h) => (
                        <span key={h.hostId} className={`mini-tag ${h.environment === 'prod' ? 'text-danger' : ''}`}>
                          {h.hostLabel} [{h.environment.toUpperCase()}]{h.rolledBack ? ' ✓ rolled back' : ''}
                        </span>
                      ))}
                    </div>
                  </div>
                );
              })
            )}
          </div>

          {mcpVerifies.length > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <h4 style={{ margin: 0, fontSize: 13 }}>{t('aiOps.pendingVerifiesTitle')}</h4>
              {mcpVerifies.map((v) => (
                <div key={v.verifyId} className="info-card" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <strong>{v.hostLabel}</strong>
                      <span className={`mini-tag ${v.environment === 'prod' ? 'text-danger' : ''}`}>
                        {v.environment.toUpperCase()}
                      </span>
                      <code className="mono-xs">{v.resolvedPath}</code>
                    </div>
                    <div className="mono-xs muted-text">
                      orig: {v.originalSha256.slice(0, 12)}… · target: {v.writtenSha256.slice(0, 12)}…
                      {v.lastCheck && ` · status: ${v.lastCheck.state}`}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn-secondary btn-sm"
                    disabled={verifyingId === v.verifyId}
                    onClick={() => void handleReverify(v.verifyId)}
                  >
                    <ShieldCheck size={13} />
                    <span>{t('aiOps.reverifyBtn')}</span>
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Runtime Redacted Diff Modal */}
      {activeDiff && (
        <Dialog
          open
          onClose={() => setActiveDiff(null)}
          ariaLabelledBy="ai-ops-diff-title"
          cardClassName="modal-card modal-card-lg"
        >
            <div className="modal-header">
              <div>
                <h3 id="ai-ops-diff-title" style={{ margin: 0 }}>{t('aiOps.diffTitle')}</h3>
                <div className="muted-text" style={{ fontSize: 12, marginTop: 2 }}>
                  {activeDiff.targetLabel} · <code>{activeDiff.remotePath}</code> (+{activeDiff.addedLines} / -{activeDiff.removedLines})
                </div>
              </div>
              <button type="button" className="btn-secondary btn-xs" onClick={() => setActiveDiff(null)}>
                Close
              </button>
            </div>
            <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div className="muted-text" style={{ fontSize: 11.5 }}>{t('aiOps.diffMemoryNotice')}</div>
              <RichDiffViewer diffText={activeDiff.diffText} t={t} maxHeight={460} />
            </div>
        </Dialog>
      )}

      {/* Explicit 2-step Human Takeover MCP Rollback Modal (P1-6) */}
      {takeoverTarget && (
        <Dialog
          open
          role="alertdialog"
          onClose={() => !takeoverBusy && setTakeoverTarget(null)}
          closeOnBackdrop={!takeoverBusy}
          closeOnEscape={!takeoverBusy}
          ariaLabelledBy="ai-ops-takeover-title"
          cardClassName="modal-card"
        >
            <div className="modal-header">
              <h3 id="ai-ops-takeover-title" style={{ margin: 0 }}>{t('aiOps.takeoverTitle')}</h3>
            </div>
            <div className="modal-body form-grid">
              <div className="err-box">{t('aiOps.takeoverWarn')}</div>
              <div className="info-card">
                <div className="info-kv">
                  <span>Origin MCP Agent</span>
                  <strong>
                    {takeoverTarget.initiatedBy?.kind === 'mcp'
                      ? takeoverTarget.initiatedBy.clientName
                      : takeoverTarget.ownerWindow}
                  </strong>
                </div>
                <div className="info-kv">
                  <span>Remote Path</span>
                  <code className="mono-xs">{takeoverTarget.remotePath}</code>
                </div>
                <div className="info-kv">
                  <span>Targets</span>
                  <span style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                    {takeoverTarget.hosts
                      .filter((h) => !h.rolledBack)
                      .map((h) => (
                        <span key={h.hostId} className={`mini-tag ${h.environment === 'prod' ? 'text-danger' : ''}`}>
                          {h.hostLabel} [{h.environment.toUpperCase()}]
                        </span>
                      ))}
                  </span>
                </div>
              </div>

              {protectedHostIdsForBatch(takeoverTarget).length > 0 && (
                <label className="form-check">
                  <input
                    type="checkbox"
                    checked={takeoverProtectedAck}
                    onChange={(e) => setTakeoverProtectedAck(e.target.checked)}
                  />
                  <span>{t('aiOps.takeoverProtectedCheck')}</span>
                </label>
              )}

              <label className="form-check">
                <input
                  type="checkbox"
                  checked={takeoverTofu}
                  onChange={(e) => setTakeoverTofu(e.target.checked)}
                />
                <span>{t('aiOps.takeoverTofuCheck')}</span>
              </label>
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn-secondary"
                disabled={takeoverBusy}
                onClick={() => setTakeoverTarget(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-danger"
                disabled={
                  takeoverBusy ||
                  (protectedHostIdsForBatch(takeoverTarget).length > 0 && !takeoverProtectedAck)
                }
                onClick={() => void handleConfirmTakeoverRollback()}
              >
                {takeoverBusy ? '...' : t('aiOps.takeoverConfirm')}
              </button>
            </div>
        </Dialog>
      )}
    </div>
  );
};
