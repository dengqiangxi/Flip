import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  KeyRound,
  RefreshCw,
  X,
} from 'lucide-react';
import type { I18nKey } from '../lib/i18n';
import type {
  HostRecoveryItem,
  RecoveryProgressEvent,
  RecoveryStageStatus,
} from '../types';

interface RecoveryStatusBarProps {
  event: RecoveryProgressEvent | null;
  t: (key: I18nKey) => string;
  onRetryFailed: () => Promise<void> | void;
  onAuthHost: (groupKey: string) => Promise<void> | void;
  onDismiss: () => Promise<void> | void;
}

function stageLabel(status: RecoveryStageStatus, t: (k: I18nKey) => string): string {
  switch (status) {
    case 'healthy':
      return t('recovery.stageHealthy');
    case 'recovered':
      return t('recovery.stageRecovered');
    case 'recovering':
      return t('recovery.stageRecovering');
    case 'probing':
      return t('recovery.stageProbing');
    case 'needs_manual_auth':
      return t('recovery.stageNeedsAuth');
    case 'failed':
      return t('recovery.stageFailed');
    case 'skipped':
      return t('recovery.stageSkipped');
    default:
      return t('recovery.stageIdle');
  }
}

function stageTone(status: RecoveryStageStatus): string {
  switch (status) {
    case 'healthy':
    case 'recovered':
      return 'var(--ui-ok)';
    case 'needs_manual_auth':
    case 'recovering':
    case 'probing':
      return 'var(--ui-warn)';
    case 'failed':
      return 'var(--ui-danger)';
    default:
      return 'var(--ui-text-muted)';
  }
}

export const RecoveryStatusBar: React.FC<RecoveryStatusBarProps> = ({
  event,
  t,
  onRetryFailed,
  onAuthHost,
  onDismiss,
}) => {
  const [expanded, setExpanded] = useState(false);
  const [retryingAll, setRetryingAll] = useState(false);
  const [pendingHosts, setPendingHosts] = useState<Record<string, boolean>>({});
  const [dismissing, setDismissing] = useState(false);

  const handleRetryFailedClick = async () => {
    if (retryingAll || dismissing || event?.inProgress) return;
    setRetryingAll(true);
    try {
      await onRetryFailed();
    } finally {
      setRetryingAll(false);
    }
  };

  const handleAuthHostClick = async (groupKey: string) => {
    if (retryingAll || dismissing || event?.inProgress || pendingHosts[groupKey]) return;
    setPendingHosts((prev) => ({ ...prev, [groupKey]: true }));
    try {
      await onAuthHost(groupKey);
    } finally {
      setPendingHosts((prev) => {
        if (!prev[groupKey]) return prev;
        const next = { ...prev };
        delete next[groupKey];
        return next;
      });
    }
  };

  const handleDismissClick = async () => {
    if (dismissing) return;
    setDismissing(true);
    try {
      await onDismiss();
    } finally {
      setDismissing(false);
    }
  };

  const hasUrgent = Boolean(
    event && (event.needsManualAuthCount > 0 || event.failedCount > 0),
  );

  useEffect(() => {
    if (hasUrgent) {
      setExpanded(true);
    }
  }, [hasUrgent, event?.runId]);

  // Auto-dismiss a clean all-recovered banner after 8s unless user expanded details
  useEffect(() => {
    if (
      !event ||
      event.inProgress ||
      !event.hadActionableWork ||
      event.failedCount > 0 ||
      event.needsManualAuthCount > 0 ||
      expanded
    ) {
      return;
    }
    const timer = window.setTimeout(() => {
      onDismiss();
    }, 8000);
    return () => window.clearTimeout(timer);
  }, [event, expanded, onDismiss]);

  if (!event) return null;
  const isManualTrigger =
    event.trigger === 'manual_retry' || event.trigger === 'manual_auth_host';
  // Stay unobtrusive when an automatic wake/network probe confirms all connections are healthy.
  if (!event.hadActionableWork && !isManualTrigger) {
    return null;
  }

  const actionableHosts = event.hosts.filter(
    (h) => h.overall !== 'healthy' || isManualTrigger,
  );
  if (actionableHosts.length === 0 && !event.inProgress) {
    return null;
  }

  const recoveredCount = event.hosts.filter((h) => h.overall === 'recovered').length;
  const borderColor =
    event.failedCount > 0
      ? 'var(--ui-danger)'
      : event.needsManualAuthCount > 0 || event.inProgress
        ? 'var(--ui-warn)'
        : 'var(--ui-ok)';

  const renderPill = (prefix: string, status: RecoveryStageStatus) => {
    if (status === 'idle') return null;
    const tone = stageTone(status);
    return (
      <span
        className="mono-xs"
        style={{
          padding: '1px 6px',
          borderRadius: 4,
          border: `1px solid color-mix(in srgb, ${tone} 40%, transparent)`,
          color: tone,
          background: `color-mix(in srgb, ${tone} 10%, transparent)`,
          fontSize: 10.5,
        }}
      >
        {prefix}: {stageLabel(status, t)}
      </span>
    );
  };

  return (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: 6,
        padding: '6px 12px',
        background: 'var(--ui-surface)',
        borderBottom: `1px solid color-mix(in srgb, ${borderColor} 45%, var(--ui-border))`,
        fontSize: 12,
        flexShrink: 0,
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
        {event.inProgress ? (
          <RefreshCw size={13} className="spin" style={{ color: 'var(--ui-warn)' }} />
        ) : event.failedCount > 0 || event.needsManualAuthCount > 0 ? (
          <AlertTriangle size={13} style={{ color: borderColor }} />
        ) : (
          <CheckCircle2 size={13} style={{ color: 'var(--ui-ok)' }} />
        )}

        <strong style={{ fontSize: 12 }}>
          {event.inProgress
            ? `${t('recovery.inProgress')} (${event.completedHosts}/${event.totalHosts})`
            : t('recovery.done')}
        </strong>

        {recoveredCount > 0 && (
          <span className="muted-text" style={{ color: 'var(--ui-ok)' }}>
            {recoveredCount} {t('recovery.recoveredSummary')}
          </span>
        )}
        {event.needsManualAuthCount > 0 && (
          <span style={{ color: 'var(--ui-warn)', fontWeight: 500 }}>
            {event.needsManualAuthCount} {t('recovery.needsAuthSummary')}
          </span>
        )}
        {event.failedCount > 0 && (
          <span style={{ color: 'var(--ui-danger)', fontWeight: 500 }}>
            {event.failedCount} {t('recovery.failedSummary')}
          </span>
        )}

        <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 6 }}>
          {!event.inProgress && (event.failedCount > 0 || event.needsManualAuthCount > 0) && (
            <button
              type="button"
              className="btn-secondary btn-xs"
              disabled={retryingAll || dismissing}
              onClick={() => void handleRetryFailedClick()}
            >
              <RefreshCw size={11} className={retryingAll ? 'spin' : undefined} />
              {retryingAll ? t('recovery.retrying') : t('recovery.retryFailed')}
            </button>
          )}
          {actionableHosts.length > 0 && (
            <button
              type="button"
              className="btn-ghost btn-xs"
              onClick={() => setExpanded((v) => !v)}
            >
              {expanded ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
              {expanded ? t('recovery.collapse') : t('recovery.details')}
            </button>
          )}
          <button
            type="button"
            className="icon-btn"
            style={{ width: 22, height: 22 }}
            title={t('recovery.dismiss')}
            disabled={dismissing}
            onClick={() => void handleDismissClick()}
          >
            <X size={12} />
          </button>
        </div>
      </div>

      {expanded && actionableHosts.length > 0 && (
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: 4,
            paddingTop: 4,
            borderTop: '1px solid var(--ui-border)',
            maxHeight: 168,
            overflowY: 'auto',
          }}
        >
          {actionableHosts.map((h: HostRecoveryItem) => (
            <div
              key={h.groupKey}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 8,
                flexWrap: 'wrap',
                padding: '3px 4px',
                borderRadius: 6,
                background: 'var(--ui-bg)',
              }}
            >
              <span style={{ fontWeight: 600, minWidth: 110 }}>{h.label}</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: 4, flexWrap: 'wrap' }}>
                {renderPill('SSH', h.sshStatus)}
                {renderPill('SFTP', h.sftpStatus)}
                {renderPill('PF', h.pfStatus)}
              </div>
              {h.sftpCwdFallbackCount > 0 && (
                <span className="muted-text" style={{ fontSize: 11 }}>
                  ({t('recovery.cwdFallbackHint')})
                </span>
              )}
              {h.error && (
                <span
                  className="mono-xs truncate"
                  style={{
                    color:
                      h.overall === 'needs_manual_auth'
                        ? 'var(--ui-warn)'
                        : 'var(--ui-danger)',
                    maxWidth: 340,
                    fontSize: 11,
                  }}
                  title={h.error}
                >
                  {h.error.replace(/^RECOVERY_NEEDS_MANUAL_AUTH:\s*/i, '')}
                </span>
              )}
              <div style={{ marginLeft: 'auto', display: 'flex', gap: 4 }}>
                {h.overall === 'needs_manual_auth' && (
                  <button
                    type="button"
                    className="btn-primary btn-xs"
                    disabled={event.inProgress || retryingAll || dismissing || Boolean(pendingHosts[h.groupKey])}
                    onClick={() => void handleAuthHostClick(h.groupKey)}
                  >
                    {pendingHosts[h.groupKey] ? (
                      <RefreshCw size={11} className="spin" />
                    ) : (
                      <KeyRound size={11} />
                    )}
                    {pendingHosts[h.groupKey] ? t('recovery.retrying') : t('recovery.authAndReconnect')}
                  </button>
                )}
                {h.overall === 'failed' && (
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    disabled={event.inProgress || retryingAll || dismissing || Boolean(pendingHosts[h.groupKey])}
                    onClick={() => void handleAuthHostClick(h.groupKey)}
                  >
                    <RefreshCw size={11} className={pendingHosts[h.groupKey] ? 'spin' : undefined} />
                    {pendingHosts[h.groupKey] ? t('recovery.retrying') : t('recovery.retryFailed')}
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
