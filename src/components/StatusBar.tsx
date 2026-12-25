import React from 'react';
import { Bell } from 'lucide-react';
import type { I18nKey } from '../lib/i18n';
import { useKeyedValue } from '../lib/keyedStore';
import { terminalDimsStore } from '../state/terminalStores';

interface StatusBarProps {
  connectionLabel: string;
  connectionOnline: boolean;
  activeSessionId?: string | null;
  dimensionsLabel?: string | null;
  unreadCount: number;
  unreadErrorCount: number;
  drawerOpen: boolean;
  t: (key: I18nKey) => string;
  onToggleDrawer: () => void;
}

const StatusBarInner: React.FC<StatusBarProps> = ({
  connectionLabel,
  connectionOnline,
  activeSessionId,
  dimensionsLabel,
  unreadCount,
  unreadErrorCount,
  drawerOpen,
  t,
  onToggleDrawer,
}) => {
  const liveDims = useKeyedValue(terminalDimsStore, activeSessionId);
  const resolvedDimsLabel =
    dimensionsLabel !== undefined
      ? dimensionsLabel
      : liveDims && liveDims.cols > 0 && liveDims.rows > 0
        ? `UTF-8 | ${liveDims.cols}×${liveDims.rows}`
        : 'UTF-8';
  const badgeTone =
    unreadErrorCount > 0 ? 'tone-danger' : unreadCount > 0 ? 'tone-warn' : 'tone-idle';
  const notifLabel =
    unreadCount > 0
      ? t('notif.toggleDrawerUnread').replace('{count}', String(unreadCount))
      : t('notif.toggleDrawer');

  return (
    <footer className="app-status-bar">
      <div className="status-bar-left">
        <span className={`status-bar-dot ${connectionOnline ? 'is-online' : ''}`} />
        <span className="status-bar-conn">{connectionLabel}</span>
      </div>
      <div className="status-bar-right">
        {resolvedDimsLabel && <span className="status-bar-dims">{resolvedDimsLabel}</span>}
        <button
          type="button"
          className={`status-notif-btn ${drawerOpen ? 'is-active' : ''}`}
          onClick={onToggleDrawer}
          title={notifLabel}
          aria-label={notifLabel}
          aria-expanded={drawerOpen}
        >
          <Bell size={13} strokeWidth={1.8} aria-hidden="true" />
          <span className={`status-notif-badge ${badgeTone}`} aria-hidden="true">
            {unreadCount}
          </span>
        </button>
      </div>
    </footer>
  );
};

export const StatusBar = React.memo(StatusBarInner);
StatusBar.displayName = 'StatusBar';
