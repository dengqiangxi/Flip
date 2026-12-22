import React, { useEffect, useState } from 'react';
import { AlertCircle, AlertTriangle, Check, Copy, X } from 'lucide-react';
import type { I18nKey } from '../lib/i18n';
import {
  copyTextToClipboard,
  filterNotifications,
  formatNotificationTime,
  type NotificationEntry,
  type NotificationFilter,
} from '../lib/notificationCenter';

interface NotificationCenterDrawerProps {
  open: boolean;
  entries: NotificationEntry[];
  t: (key: I18nKey) => string;
  onClose: () => void;
  onClearAll: () => void;
}

export const NotificationCenterDrawer: React.FC<NotificationCenterDrawerProps> = ({
  open,
  entries,
  t,
  onClose,
  onClearAll,
}) => {
  const [filter, setFilter] = useState<NotificationFilter>('all');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [open, onClose]);

  useEffect(() => {
    if (!copiedId) return;
    const timer = window.setTimeout(() => setCopiedId(null), 1200);
    return () => window.clearTimeout(timer);
  }, [copiedId]);

  if (!open) return null;

  const filtered = filterNotifications(entries, filter);
  const errorCount = entries.filter((e) => e.tone === 'danger').length;
  const warnCount = entries.filter((e) => e.tone === 'warn').length;

  const handleCopy = async (entry: NotificationEntry) => {
    const ok = await copyTextToClipboard(entry.text);
    if (ok) {
      setCopiedId(entry.id);
    }
  };

  return (
    <aside
      className="notif-drawer"
      role="region"
      aria-label={t('notif.title')}
    >
      <div className="notif-drawer-header">
        <div className="notif-drawer-title-row">
          <span className="notif-drawer-title">{t('notif.title')}</span>
        </div>
        <div className="notif-drawer-header-actions">
          {entries.length > 0 && (
            <button
              type="button"
              className="notif-clear-btn"
              onClick={onClearAll}
            >
              {t('notif.clearAll')}
            </button>
          )}
          <button
            type="button"
            className="icon-btn notif-close-btn"
            onClick={onClose}
            aria-label={t('notif.dismiss')}
            title={t('notif.dismiss')}
          >
            <X size={13} />
          </button>
        </div>
      </div>

      <div className="notif-drawer-filters" role="tablist" aria-label={t('notif.title')}>
        <button
          type="button"
          role="tab"
          aria-selected={filter === 'all'}
          className={`notif-filter-pill ${filter === 'all' ? 'active' : ''}`}
          onClick={() => setFilter('all')}
        >
          {t('notif.filterAll')}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={filter === 'danger'}
          className={`notif-filter-pill ${filter === 'danger' ? 'active' : ''}`}
          onClick={() => setFilter('danger')}
        >
          {t('notif.filterErrors')}
          {errorCount > 0 && <span className="notif-filter-count">{errorCount}</span>}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={filter === 'warn'}
          className={`notif-filter-pill ${filter === 'warn' ? 'active' : ''}`}
          onClick={() => setFilter('warn')}
        >
          {t('notif.filterWarnings')}
          {warnCount > 0 && <span className="notif-filter-count">{warnCount}</span>}
        </button>
      </div>

      <div className="notif-drawer-list">
        {filtered.length === 0 ? (
          <div className="notif-drawer-empty">{t('notif.empty')}</div>
        ) : (
          filtered.map((entry) => {
            const isDanger = entry.tone === 'danger';
            const isCopied = copiedId === entry.id;
            return (
              <div
                key={entry.id}
                className={`notif-card tone-${entry.tone}`}
              >
                <div className="notif-card-body">
                  {isDanger ? (
                    <AlertCircle size={15} className="notif-card-icon tone-danger" />
                  ) : (
                    <AlertTriangle size={15} className="notif-card-icon tone-warn" />
                  )}
                  <p className="notif-card-text">{entry.text}</p>
                </div>
                <div className="notif-card-footer">
                  <div className="notif-card-meta">
                    <span className="notif-card-time">{formatNotificationTime(entry.timestamp)}</span>
                    {entry.source && <span className="notif-card-source">{entry.source}</span>}
                  </div>
                  <button
                    type="button"
                    className="notif-copy-btn"
                    onClick={() => void handleCopy(entry)}
                  >
                    {isCopied ? <Check size={11} /> : <Copy size={11} />}
                    <span>{isCopied ? t('notif.copied') : t('notif.copy')}</span>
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
