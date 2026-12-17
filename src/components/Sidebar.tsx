import React from 'react';
import {
  ArrowLeftRight,
  Code2,
  Cpu,
  Film,
  FolderOpen,
  KeyRound,
  PanelLeft,
  Plus,
  Search,
  Server,
  Settings,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type { EnvTag, HostRecord, NavSection, VaultStatus } from '../types';
import type { I18nKey } from '../lib/i18n';
import type { SettingsTab } from './SettingsModal';

interface SidebarProps {
  collapsed: boolean;
  activeSection: NavSection;
  vault: VaultStatus;
  mcpEnabled: boolean;
  tabsCount: number;
  hosts: HostRecord[];
  activeTunnelsCount: number;
  t: (key: I18nKey) => string;
  onSelectSection: (section: NavSection) => void;
  onToggleCollapsed: () => void;
  onNewLocalTerminal: () => void;
  onOpenPalette: () => void;
  onQuickConnectHost: (host: HostRecord) => void;
  onOpenSettings: (tab?: SettingsTab) => void;
}

export function inferEnvFromText(text: string): EnvTag {
  const hay = text.toLowerCase();
  if (hay.includes('prod') || hay.includes('prd') || hay.includes('online')) return 'prod';
  if (hay.includes('stag') || hay.includes('stg') || hay.includes('pre') || hay.includes('uat')) {
    return 'staging';
  }
  return 'dev';
}

export function inferHostEnv(host: HostRecord): EnvTag {
  return inferEnvFromText(`${host.label} ${host.tags.join(' ')}`);
}

export const Sidebar: React.FC<SidebarProps> = ({
  collapsed,
  activeSection,
  vault,
  mcpEnabled,
  tabsCount,
  hosts,
  activeTunnelsCount,
  t,
  onSelectSection,
  onToggleCollapsed,
  onNewLocalTerminal,
  onOpenPalette,
  onQuickConnectHost,
  onOpenSettings,
}) => {
  const navItems: Array<{
    id: NavSection;
    icon: React.ReactNode;
    labelKey: I18nKey;
    count?: number;
    countHighlight?: boolean;
  }> = [
    { id: 'terminals', icon: <Terminal size={15} strokeWidth={1.65} />, labelKey: 'nav.terminals', count: tabsCount },
    { id: 'hosts', icon: <Server size={15} strokeWidth={1.65} />, labelKey: 'nav.hosts', count: hosts.length },
    { id: 'sftp', icon: <FolderOpen size={15} strokeWidth={1.65} />, labelKey: 'nav.sftp' },
    {
      id: 'portForwarding',
      icon: <ArrowLeftRight size={15} strokeWidth={1.65} />,
      labelKey: 'nav.portForwarding',
      count: activeTunnelsCount > 0 ? activeTunnelsCount : undefined,
      countHighlight: activeTunnelsCount > 0,
    },
    { id: 'keychain', icon: <KeyRound size={15} strokeWidth={1.65} />, labelKey: 'nav.keychain' },
    { id: 'knownHosts', icon: <ShieldCheck size={15} strokeWidth={1.65} />, labelKey: 'nav.knownHosts' },
    { id: 'snippets', icon: <Code2 size={15} strokeWidth={1.65} />, labelKey: 'nav.snippets' },
    { id: 'logs', icon: <Film size={15} strokeWidth={1.65} />, labelKey: 'nav.logs' },
  ];

  const recentHosts = [...hosts]
    .sort((a, b) => (b.lastUsedAt ?? '').localeCompare(a.lastUsedAt ?? ''))
    .slice(0, 5);

  return (
    <aside className={`sidebar ${collapsed ? 'is-minimal' : ''}`}>
      <div className="sidebar-top-row" data-tauri-drag-region>
        {!collapsed && (
          <>
            <div className="sidebar-brand-chip">
              <img
                className="sidebar-brand-logo"
                src="/flip-logo.png"
                alt="flip"
                width={20}
                height={20}
                draggable={false}
              />
              <span>{t('app.name')}</span>
            </div>
            <button
              type="button"
              className="icon-btn"
              title={t('nav.collapseSidebar')}
              onClick={onToggleCollapsed}
            >
              <PanelLeft size={15} strokeWidth={1.65} />
            </button>
          </>
        )}
      </div>

      <div className="sidebar-quick-bar">
        <button
          type="button"
          className="sidebar-search-trigger"
          title={t('tab.commandPalette')}
          onClick={onOpenPalette}
        >
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <Search size={13} strokeWidth={1.7} />
            <span className="hide-when-minimal">{t('nav.quickJump')}</span>
          </span>
          <kbd className="hide-when-minimal">⌘K</kbd>
        </button>
        <button
          type="button"
          className="sidebar-new-btn"
          title={`${t('nav.newLocal')} (⌘T)`}
          onClick={onNewLocalTerminal}
        >
          <Plus size={15} strokeWidth={2} />
        </button>
      </div>

      <nav className="sidebar-nav">
        <div className="sidebar-group-title">{t('nav.workspace')}</div>
        {navItems.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`nav-item ${activeSection === item.id ? 'active' : ''}`}
            title={t(item.labelKey)}
            onClick={() => onSelectSection(item.id)}
          >
            <span className="nav-icon">{item.icon}</span>
            <span className="nav-label hide-when-minimal">{t(item.labelKey)}</span>
            {item.count !== undefined && item.count > 0 && (
              <span
                className="nav-count hide-when-minimal"
                style={item.countHighlight ? { color: 'var(--ui-ok)', opacity: 1 } : undefined}
              >
                {item.count}
              </span>
            )}
          </button>
        ))}

        {!collapsed && recentHosts.length > 0 && (
          <>
            <div className="sidebar-group-title">{t('nav.quickConnect')}</div>
            {recentHosts.map((host) => {
              const env = inferHostEnv(host);
              return (
                <button
                  key={host.id}
                  type="button"
                  className="sidebar-quick-host"
                  title={`${host.label} (${host.address}:${host.port})`}
                  onClick={() => onQuickConnectHost(host)}
                >
                  <span className={`env-dot env-dot-${env}`} />
                  <span className="sidebar-quick-host-label">{host.label}</span>
                  <span className="nav-count">{host.port}</span>
                </button>
              );
            })}
          </>
        )}
      </nav>

      <div className="sidebar-footer">
        <div className="sidebar-status-row">
          <button
            type="button"
            className={`vault-pill ${vault.unlocked ? 'unlocked' : 'locked'}`}
            onClick={() => onOpenSettings('security')}
            title={
              vault.warning ??
              (vault.unlocked ? t('nav.vaultUnlocked') : t('nav.vaultLocked'))
            }
          >
            <span className="vault-dot" />
            <span className="hide-when-minimal">
              {vault.unlocked ? 'Vault' : t('nav.vaultLocked')}
            </span>
          </button>
          <button
            type="button"
            className="vault-pill"
            onClick={() => onOpenSettings('mcp')}
            title={mcpEnabled ? 'MCP Server: ON' : 'MCP Server: OFF'}
          >
            <Cpu
              size={12}
              strokeWidth={1.7}
              style={{ color: mcpEnabled ? 'var(--ui-mcp)' : 'var(--ui-text-muted)' }}
            />
            <span className="hide-when-minimal">MCP</span>
          </button>
        </div>

        <button
          type="button"
          className="nav-item"
          title={`${t('nav.settings')} (⌘,)`}
          onClick={() => onOpenSettings('appearance')}
        >
          <span className="nav-icon">
            <Settings size={15} strokeWidth={1.65} />
          </span>
          <span className="nav-label hide-when-minimal">{t('nav.settings')}</span>
          <span className="nav-count hide-when-minimal">⌘,</span>
        </button>
      </div>
    </aside>
  );
};
