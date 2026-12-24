import React, { useEffect, useMemo, useState } from 'react';
import { ShieldAlert, X } from 'lucide-react';
import type { McpApprovalDecision, McpApprovalRequest } from '../types';
import type { I18nKey } from '../lib/i18n';
import { computeApprovalRemainingSecs, isBatchApprovableApproval } from '../lib/mcpApproval';
import { Drawer } from './ui/Dialog';
import { IconButton } from './ui/Controls';

interface ApprovalDrawerProps {
  open: boolean;
  queue: McpApprovalRequest[];
  t: (key: I18nKey) => string;
  onClose: () => void;
  onInspect: (requestId: string) => void;
  onRespond: (requestId: string, decision: McpApprovalDecision) => Promise<void>;
  onApproveBatch?: (requestIds: string[]) => Promise<void>;
  onDenyAll: () => Promise<void>;
  onOpenAiOpsCenter: () => void;
}

export const ApprovalDrawer: React.FC<ApprovalDrawerProps> = ({
  open,
  queue,
  t,
  onClose,
  onInspect,
  onRespond,
  onApproveBatch,
  onDenyAll,
  onOpenAiOpsCenter,
}) => {
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [batchAction, setBatchAction] = useState<'approve' | 'deny' | null>(null);
  const busyAll = batchAction !== null;
  const [busyIds, setBusyIds] = useState<Record<string, 'approve' | 'deny'>>({});
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());

  const eligibleIds = useMemo(
    () => queue.filter(isBatchApprovableApproval).map((r) => r.requestId),
    [queue],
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

  useEffect(() => {
    if (!open || queue.length === 0) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 500);
    return () => window.clearInterval(id);
  }, [open, queue.length]);

  const toggleSelected = (requestId: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(requestId)) next.delete(requestId);
      else next.add(requestId);
      return next;
    });
  };

  const runBatchApprove = async (ids: string[]) => {
    if (!onApproveBatch || busyAll || ids.length === 0) return;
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
    if (busyAll || busyIds[requestId]) return;
    setBusyIds((prev) => ({ ...prev, [requestId]: mode }));
    try {
      await onRespond(requestId, decision);
    } finally {
      setBusyIds((prev) => {
        if (!(requestId in prev)) return prev;
        const next = { ...prev };
        delete next[requestId];
        return next;
      });
    }
  };

  return (
    <Drawer
      open={open}
      onClose={onClose}
      modal
      ariaLabel={t('aiOps.drawerTitle')}
      className="anim-drawer approval-drawer"
    >
      <div className="approval-drawer-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
          <ShieldAlert size={15} />
          <strong style={{ fontSize: 13 }}>{t('aiOps.drawerTitle')}</strong>
          <span className="mini-tag tabular-nums">{queue.length}</span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
          <button
            type="button"
            className="btn-secondary btn-xs"
            onClick={() => {
              onClose();
              onOpenAiOpsCenter();
            }}
          >
            {t('nav.aiOps')}
          </button>
          <IconButton label={t('pane.close')} title={t('pane.close')} onClick={onClose}>
            <X size={14} />
          </IconButton>
        </div>
      </div>

      {queue.length > 0 && (
        <div className="approval-drawer-batchbar">
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            {onApproveBatch && eligibleIds.length > 0 && (
              <>
                <button
                  type="button"
                  className="btn-ghost btn-xs"
                  disabled={busyAll}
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
                    className="btn-primary btn-xs"
                    disabled={busyAll}
                    onClick={() => void runBatchApprove(selectedEligibleIds)}
                  >
                    {batchAction === 'approve'
                      ? t('aiOps.approving')
                      : `${t('aiOps.approveSelected')} (${selectedEligibleIds.length})`}
                  </button>
                )}
                <button
                  type="button"
                  className={selectedEligibleIds.length > 0 ? 'btn-secondary btn-xs' : 'btn-primary btn-xs'}
                  disabled={busyAll}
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
            className="btn-danger btn-xs"
            disabled={busyAll}
            onClick={async () => {
              if (busyAll) return;
              setBatchAction('deny');
              try {
                await onDenyAll();
              } finally {
                setBatchAction(null);
              }
            }}
          >
            {batchAction === 'deny' ? t('aiOps.denying') : t('aiOps.denyAll')}
          </button>
        </div>
      )}

      <div style={{ flex: 1, overflowY: 'auto', padding: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
        {queue.length === 0 ? (
          <div className="muted-text" style={{ textAlign: 'center', padding: '28px 12px' }}>
            {t('aiOps.drawerEmpty')}
          </div>
        ) : (
          queue.map((req) => {
            const remSecs = computeApprovalRemainingSecs(req, nowMs);
            const isHigh = req.priority === 'high';
            const canQuickApprove = isBatchApprovableApproval(req);
            const isSelected = canQuickApprove && selectedIds.has(req.requestId);
            const rowBusy = busyIds[req.requestId];
            const detail = req.detail;
            const title =
              detail.kind === 'clientAuthorize'
                ? `${detail.caller.clientName} · ${t('mcp.approveClientTitle')}`
                : `${detail.clientName} · ${detail.tool}`;
            const sub =
              detail.kind === 'clientAuthorize'
                ? `${detail.requestedTool} (${detail.requiredScope})`
                : `${detail.targetLabel}`;
            const preview =
              detail.kind === 'clientAuthorize' ? detail.caller.fingerprint : detail.summary;
            const targetEnv =
              detail.kind === 'toolConfirm' ? (detail.targetEnvironment ?? null) : null;
            const hasMeta = detail.kind === 'toolConfirm' && detail.hasMetacharacters;

            return (
              <div
                key={req.requestId}
                className="info-card"
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                  padding: '10px 12px',
                  borderColor: isHigh
                    ? 'color-mix(in srgb, var(--ui-danger) 55%, var(--ui-border))'
                    : isSelected
                      ? 'var(--ui-accent)'
                      : undefined,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, flexWrap: 'wrap' }}>
                    {canQuickApprove && (
                      <input
                        type="checkbox"
                        checked={isSelected}
                        disabled={busyAll || Boolean(rowBusy)}
                        aria-label={`${t('aiOps.approveSelected')}: #${req.queueSeq ?? '-'} ${title}`}
                        onChange={() => toggleSelected(req.requestId)}
                      />
                    )}
                    <span className={`mini-tag ${isHigh ? 'text-danger' : ''}`}>
                      #{req.queueSeq ?? '-'} {isHigh ? t('aiOps.priorityHigh') : t('aiOps.priorityNormal')}
                    </span>
                    {targetEnv && (
                      <span
                        className={`mini-tag ${targetEnv === 'prod' ? 'text-danger' : ''}`}
                      >
                        {targetEnv.toUpperCase()}
                      </span>
                    )}
                    {hasMeta && (
                      <span className="mini-tag text-warn">{t('aiOps.shellMetaTag')}</span>
                    )}
                  </div>
                  <span className="mono-xs muted-text tabular-nums">{remSecs}s</span>
                </div>

                <div style={{ fontSize: 12.5, fontWeight: 600, wordBreak: 'break-word' }}>{title}</div>
                <div className="muted-text" style={{ fontSize: 11.5, wordBreak: 'break-word' }}>
                  {sub}
                </div>
                <pre className="mono-xs approval-preview">{preview}</pre>

                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 6, marginTop: 2 }}>
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    disabled={busyAll || Boolean(rowBusy)}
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
                    className={canQuickApprove ? 'btn-secondary btn-xs' : isHigh ? 'btn-danger btn-xs' : 'btn-primary btn-xs'}
                    disabled={busyAll || Boolean(rowBusy)}
                    onClick={() => onInspect(req.requestId)}
                  >
                    {t('aiOps.reviewNow')}
                  </button>
                  {canQuickApprove && (
                    <button
                      type="button"
                      className="btn-primary btn-xs"
                      disabled={busyAll || Boolean(rowBusy)}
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
    </Drawer>
  );
};
