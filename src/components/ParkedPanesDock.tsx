import React, { useEffect, useState } from 'react';
import { IconButton } from './ui/Controls';
import {
  ArrowUpRight,
  EyeOff,
  Inbox,
  PictureInPicture2,
  X,
} from 'lucide-react';
import type {
  AuthPromptRequest,
  CommandBlock,
  ParkedPaneEntry,
  SessionInfo,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  formatWaitDuration,
  sortParkedPanes,
  type PaneAttentionBucket,
} from '../lib/parkedPanes';

interface ParkedPanesDockProps {
  open: boolean;
  parkedPanes: ParkedPaneEntry[];
  sessions: Record<string, SessionInfo>;
  commandBlocks: Record<string, CommandBlock[]>;
  authPrompts: AuthPromptRequest[];
  t: (key: I18nKey) => string;
  onClose: () => void;
  onRestorePane: (sessionId: string) => void;
  onFloatPip: (sessionId: string) => void;
  onCloseSession: (sessionId: string) => void;
  onPeekNextWaiting: () => void;
}

const BUCKET_LABEL_KEYS: Record<PaneAttentionBucket, I18nKey> = {
  needs_you: 'park.bucketNeedsYou',
  failed: 'park.bucketFailed',
  done: 'park.bucketDone',
  working: 'park.bucketWorking',
  idle: 'park.bucketIdle',
};

export const ParkedPanesDock: React.FC<ParkedPanesDockProps> = ({
  open,
  parkedPanes,
  sessions,
  commandBlocks,
  authPrompts,
  t,
  onClose,
  onRestorePane,
  onFloatPip,
  onCloseSession,
  onPeekNextWaiting,
}) => {
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    if (!open || parkedPanes.length === 0) return;
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [open, parkedPanes.length]);

  if (!open) return null;

  const activeAuthSessionIds = new Set(authPrompts.map((p) => p.sessionId));
  const sorted = sortParkedPanes(parkedPanes, sessions, commandBlocks, activeAuthSessionIds);

  return (
    <aside className="parked-dock" aria-label={t('park.title')}>
      <div className="parked-dock-header">
        <div className="parked-dock-title-wrap">
          <Inbox size={14} strokeWidth={1.8} />
          <strong>{t('park.title')}</strong>
          <span className="parked-dock-count tabular-nums">{parkedPanes.length}</span>
        </div>
        <div className="parked-dock-header-actions">
          <button
            type="button"
            className="btn-ghost btn-xs"
            title={`${t('peek.action')} (⇧⌘U)`}
            onClick={onPeekNextWaiting}
          >
            <kbd>⇧⌘U</kbd>
          </button>
          <IconButton
            label={t('pane.close')}
            title={t('pane.close')}
            onClick={onClose}
          >
            <X size={13} />
          </IconButton>
        </div>
      </div>

      <div className="parked-dock-list">
        {sorted.length === 0 ? (
          <div className="parked-dock-empty muted-text">{t('park.empty')}</div>
        ) : (
          sorted.map(({ entry, attention }) => {
            const sess = sessions[entry.sessionId];
            const isPrivate = Boolean(sess?.privateMode ?? entry.privateMode);
            const title = sess?.title || entry.title;
            const waitText = formatWaitDuration(attention.sinceMs, nowMs);
            return (
              <div
                key={entry.sessionId}
                className={`parked-card is-bucket-${attention.bucket}`}
              >
                <div className="parked-card-head">
                  <div className="parked-card-title-row">
                    <span className={`parked-bucket-pill is-bucket-${attention.bucket}`}>
                      {t(BUCKET_LABEL_KEYS[attention.bucket])}
                    </span>
                    {entry.envTag === 'prod' && <span className="tab-prod-badge">PROD</span>}
                    {isPrivate && (
                      <span className="parked-private-badge" title={t('park.privateMasked')}>
                        <EyeOff size={10} />
                      </span>
                    )}
                    <span className="parked-card-title truncate" title={title}>
                      {title}
                    </span>
                  </div>
                  <span className="parked-card-wait mono-xs muted-text tabular-nums">
                    {waitText}
                  </span>
                </div>

                <div className="parked-card-summary mono-xs truncate">
                  {isPrivate
                    ? t('park.privateMasked')
                    : attention.summary || sess?.shell || '—'}
                </div>

                <div className="parked-card-actions">
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    onClick={() => onRestorePane(entry.sessionId)}
                  >
                    <ArrowUpRight size={11} /> {t('park.restore')}
                  </button>
                  <button
                    type="button"
                    className="btn-ghost btn-xs"
                    onClick={() => onFloatPip(entry.sessionId)}
                  >
                    <PictureInPicture2 size={11} /> {t('park.floatPip')}
                  </button>
                  <button
                    type="button"
                    className="btn-ghost btn-xs text-danger"
                    title={t('park.closeSession')}
                    onClick={() => onCloseSession(entry.sessionId)}
                  >
                    <X size={11} />
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>
    </aside>
  );
};
