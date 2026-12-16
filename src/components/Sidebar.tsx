import React from 'react';
import type { NavSection, VaultStatus } from '../types';
import type { I18nKey } from '../lib/i18n';

interface SidebarProps {
  collapsed: boolean;
  activeSection: NavSection;
  vault: VaultStatus;
  version: string;
  t: (key: I18nKey) => string;
  onSelectSection: (section: NavSection) => void;
  onNewLocalTerminal: () => void;
  onOpenSettings: (tab?: 'terminal' | 'appearance' | 'security') => void;
}

const NAV_ITEMS: Array<{ id: NavSection; icon: string; labelKey: I18nKey; badge?: string }> = [
  { id: 'terminals', icon: '>_', labelKey: 'nav.terminals' },
  { id: 'hosts', icon: '◈', labelKey: 'nav.hosts', badge: 'M2' },
  { id: 'portForwarding', icon: '⇄', labelKey: 'nav.portForwarding', badge: 'M3' },
  { id: 'sftp', icon: '▤', labelKey: 'nav.sftp', badge: 'M3' },
  { id: 'snippets', icon: '⌘', labelKey: 'nav.snippets', badge: 'M3' },
  { id: 'knownHosts', icon: '✓', labelKey: 'nav.knownHosts', badge: 'M2' },
  { id: 'keychain', icon: '⚿', labelKey: 'nav.keychain', badge: 'M2' },
  { id: 'logs', icon: '≡', labelKey: 'nav.logs', badge: 'M3' },
];

export const Sidebar: React.FC<SidebarProps> = ({
  collapsed,
  activeSection,
  vault,
  version,
  t,
  onSelectSection,
  onNewLocalTerminal,
  onOpenSettings,
}) => {
  if (collapsed) return null;

  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <div className="brand-mark">&gt;_</div>
        <div className="brand-meta">
          <span className="brand-name">{t('app.name')}</span>
          <span className="brand-version">v{version}</span>
        </div>
      </div>

      <button className="sidebar-primary-btn" onClick={onNewLocalTerminal}>
        <span>+</span>
        <span>{t('nav.newLocal')}</span>
      </button>

      <nav className="sidebar-nav">
        {NAV_ITEMS.map((item) => (
          <button
            key={item.id}
            className={`nav-item ${activeSection === item.id ? 'active' : ''}`}
            onClick={() => onSelectSection(item.id)}
          >
            <span className="nav-icon">{item.icon}</span>
            <span className="nav-label">{t(item.labelKey)}</span>
            {item.badge && <span className="nav-badge">{item.badge}</span>}
          </button>
        ))}
      </nav>

      <div className="sidebar-footer">
        <button
          className={`vault-pill ${vault.unlocked ? 'unlocked' : 'locked'}`}
          onClick={() => onOpenSettings('security')}
          title={vault.warning ?? undefined}
        >
          <span className="vault-dot" />
          <span>{vault.unlocked ? t('nav.vaultUnlocked') : t('nav.vaultLocked')}</span>
        </button>
        <button className="nav-item" onClick={() => onOpenSettings('terminal')}>
          <span className="nav-icon">⚙</span>
          <span className="nav-label">{t('nav.settings')}</span>
          <span className="nav-kbd">⌘,</span>
        </button>
      </div>
    </aside>
  );
};
