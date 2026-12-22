import React from 'react';
import { Bell } from 'lucide-react';
import type { I18nKey } from '../lib/i18n';

interface StatusBarProps {
  connectionLabel: string;
  connectionOnline: boolean;
  dimensionsLabel?: string | null;
  unreadCount: number;
  unreadErrorCount: number;
  drawerOpen: boolean;
  t: (key: I18nKey) => string;
  onToggleDrawer: () => void;
}

export const StatusBar: React.FC<StatusBarProps> = ({
  connectionLabel,
  connectionOnline,
  dimensionsLabel,
  unreadCount,
  unreadErrorCount,
  drawerOpen,
  t,
  onToggleDrawer,
}) => {
  const badgeTone =
    unreadErrorCount > 0 ? 'tone-danger' : unreadCount > 0 ? 'tone-warn' : 'tone-idle';

  return (
    <footer className="app-status-bar">
      <div className="status-bar-left">
        <span className={`status-bar-dot ${connectionOnline ? 'is-online' : ''}`} />
        <span className="status-bar-conn">{connectionLabel}</span>
      </div>
      <div className="status-bar-right">
        {dimensionsLabel && <span className="status-bar-dims">{dimensionsLabel}</span>}
        <button
          type="button"
          className={`status-notif-btn ${drawerOpen ? 'is-active' : ''}`}
          onClick={onToggleDrawer}
          title={t('notif.toggleDrawer')}
          aria-label={t('notif.toggleDrawer')}
          aria-expanded={drawerOpen}
        >
          <Bell size={13} strokeWidth={1.8} />
          <span
            className={`status-notif-badge ${badgeTone}`}
            aria-label={`${unreadCount} unread`}
          >
            {unreadCount}
          </span>
        </button>
      </div>
    </footer>
  );
};
