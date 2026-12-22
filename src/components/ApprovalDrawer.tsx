import React, { useEffect, useState } from 'react';
import { ShieldAlert, X } from 'lucide-react';
import type { McpApprovalDecision, McpApprovalRequest } from '../types';
import type { I18nKey } from '../lib/i18n';
import { computeApprovalRemainingSecs } from '../lib/mcpApproval';
import { Drawer } from './ui/Dialog';
import { IconButton } from './ui/Controls';

interface ApprovalDrawerProps {
  open: boolean;
  queue: McpApprovalRequest[];
  t: (key: I18nKey) => string;
  onClose: () => void;
  onInspect: (requestId: string) => void;
  onRespond: (requestId: string, decision: McpApprovalDecision) => Promise<void>;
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
  onDenyAll,
  onOpenAiOpsCenter,
}) => {
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [busyAll, setBusyAll] = useState(false);
  const [denyingIds, setDenyingIds] = useState<Record<string, boolean>>({});

  useEffect(() => {
    if (!open || queue.length === 0) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 500);
    return () => window.clearInterval(id);
  }, [open, queue.length]);

  return (
    <Drawer
      open={open}
      onClose={onClose}
      modal
      ariaLabel={t('aiOps.drawerTitle')}
      className="anim-drawer"
      style={{
        position: 'fixed',
        top: 42,
        right: 12,
        bottom: 16,
        width: 420,
        maxWidth: 'calc(100vw - 24px)',
        background: 'var(--bg-elevated, var(--bg-panel))',
        border: '1px solid var(--border-strong, var(--border))',
        borderRadius: 12,
        boxShadow: '0 14px 40px rgba(0, 0, 0, 0.42)',
        zIndex: 850,
        display: 'flex',
        flexDirection: 'column',
        overflow: 'hidden',
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '12px 14px',
          borderBottom: '1px solid var(--border)',
          gap: 8,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <ShieldAlert size={15} />
          <strong style={{ fontSize: 13 }}>{t('aiOps.drawerTitle')}</strong>
          <span className="mini-tag">{queue.length}</span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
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
          {queue.length > 0 && (
            <button
              type="button"
              className="btn-danger btn-xs"
              disabled={busyAll}
              onClick={async () => {
                setBusyAll(true);
                try {
                  await onDenyAll();
                } finally {
                  setBusyAll(false);
                }
              }}
            >
              {t('aiOps.denyAll')}
            </button>
          )}
          <IconButton label={t('pane.close')} title={t('pane.close')} onClick={onClose}>
            <X size={14} />
          </IconButton>
        </div>
      </div>

      <div style={{ flex: 1, overflowY: 'auto', padding: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
        {queue.length === 0 ? (
          <div className="muted-text" style={{ textAlign: 'center', padding: '28px 12px' }}>
            {t('aiOps.drawerEmpty')}
          </div>
        ) : (
          queue.map((req) => {
            const remSecs = computeApprovalRemainingSecs(req, nowMs);
            const isHigh = req.priority === 'high';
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

            return (
              <div
                key={req.requestId}
                className="info-card"
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                  padding: '10px 12px',
                  borderColor: isHigh ? 'rgba(239, 68, 68, 0.55)' : undefined,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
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
                  </div>
                  <span className="mono-xs muted-text">{remSecs}s</span>
                </div>

                <div style={{ fontSize: 12.5, fontWeight: 600, wordBreak: 'break-word' }}>{title}</div>
                <div className="muted-text" style={{ fontSize: 11.5, wordBreak: 'break-word' }}>
                  {sub}
                </div>
                <pre
                  className="mono-xs"
                  style={{
                    margin: 0,
                    padding: '6px 8px',
                    borderRadius: 6,
                    background: 'var(--bg-subtle, rgba(128,128,128,0.08))',
                    maxHeight: 72,
                    overflow: 'hidden',
                    whiteSpace: 'pre-wrap',
                    wordBreak: 'break-all',
                  }}
                >
                  {preview.slice(0, 220)}
                </pre>

                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 6, marginTop: 2 }}>
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    disabled={busyAll || Boolean(denyingIds[req.requestId])}
                    onClick={async () => {
                      if (busyAll || denyingIds[req.requestId]) return;
                      setDenyingIds((prev) => ({ ...prev, [req.requestId]: true }));
                      try {
                        await onRespond(req.requestId, {
                          approved: false,
                          grantedScopes: [],
                          allowSessionPrefix: null,
                        });
                      } finally {
                        setDenyingIds((prev) => {
                          if (!(req.requestId in prev)) return prev;
                          const next = { ...prev };
                          delete next[req.requestId];
                          return next;
                        });
                      }
                    }}
                  >
                    {denyingIds[req.requestId] ? t('aiOps.denying') : t('aiOps.quickDeny')}
                  </button>
                  <button
                    type="button"
                    className={isHigh ? 'btn-danger btn-xs' : 'btn-primary btn-xs'}
                    disabled={busyAll || Boolean(denyingIds[req.requestId])}
                    onClick={() => onInspect(req.requestId)}
                  >
                    {t('aiOps.reviewNow')}
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>
    </Drawer>
  );
};
