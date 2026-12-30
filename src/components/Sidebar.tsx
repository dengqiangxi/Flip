import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowLeftRight,
  Code2,
  Cpu,
  Film,
  FolderOpen,
  KeyRound,
  Layers,
  PanelLeft,
  Plus,
  Search,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Star,
  Terminal,
} from 'lucide-react';
import type { EnvTag, HostRecord, NavSection, VaultStatus } from '../types';
import type { I18nKey } from '../lib/i18n';
import type { SettingsTab } from './SettingsModal';
import { IconButton } from './ui/Controls';

interface SidebarProps {
  collapsed: boolean;
  activeSection: NavSection;
  vault: VaultStatus;
  mcpEnabled: boolean;
  tabsCount: number;
  hosts: HostRecord[];
  activeTunnelsCount: number;
  pendingApprovalsCount?: number;
  t: (key: I18nKey) => string;
  onSelectSection: (section: NavSection) => void;
  onToggleCollapsed: () => void;
  onNewLocalTerminal: () => void;
  onOpenPalette: () => void;
  onQuickConnectHost: (host: HostRecord) => void;
  onOpenSettings: (tab?: SettingsTab) => void;
}

const PROD_TOKENS = new Set(['prod', 'prd', 'production', 'online']);
const STAGING_TOKENS = new Set(['staging', 'stage', 'stg', 'pre', 'preprod', 'uat']);
const DEV_TOKENS = new Set(['dev', 'devel', 'development', 'test', 'testing', 'qa', 'sandbox', 'local']);

export function inferEnvFromText(text: string): EnvTag {
  const trimmed = text.trim();
  if (!trimmed) return 'unknown';
  if (trimmed.includes('生产') || trimmed.includes('正式')) return 'prod';
  if (trimmed.includes('预发') || trimmed.includes('灰度')) return 'staging';

  const tokens = trimmed
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  for (const tok of tokens) {
    if (PROD_TOKENS.has(tok)) return 'prod';
  }
  for (const tok of tokens) {
    if (STAGING_TOKENS.has(tok)) return 'staging';
  }
  if (trimmed.includes('开发') || trimmed.includes('测试')) return 'dev';
  for (const tok of tokens) {
    if (DEV_TOKENS.has(tok)) return 'dev';
  }
  return 'unknown';
}

export function inferHostEnv(host: HostRecord): EnvTag {
  return host.effectiveEnvironment ?? host.environment ?? 'unknown';
}

const SidebarInner: React.FC<SidebarProps> = ({
  collapsed,
  activeSection,
  vault,
  mcpEnabled,
  tabsCount,
  hosts,
  activeTunnelsCount,
  pendingApprovalsCount = 0,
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
    { id: 'cluster', icon: <Layers size={15} strokeWidth={1.65} />, labelKey: 'nav.cluster' },
    {
      id: 'aiOps',
      icon: <ShieldAlert size={15} strokeWidth={1.65} />,
      labelKey: 'nav.aiOps',
      count: pendingApprovalsCount > 0 ? pendingApprovalsCount : undefined,
      countHighlight: pendingApprovalsCount > 0,
    },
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

  const favoriteHosts = hosts.filter((h) => h.isFavorite);
  const recentHosts = hosts
    .filter((h) => !h.isFavorite)
    .sort((a, b) => (b.lastUsedAt ?? '').localeCompare(a.lastUsedAt ?? ''))
    .slice(0, 5);
  const [favsCollapsed, setFavsCollapsed] = useState(false);

  const [railTip, setRailTip] = useState<{ label: string; kbd?: string; top: number } | null>(null);
  const tipTimerRef = useRef<number | null>(null);

  useEffect(() => {
    if (!collapsed) {
      if (tipTimerRef.current !== null) window.clearTimeout(tipTimerRef.current);
      setRailTip(null);
    }
    return () => {
      if (tipTimerRef.current !== null) window.clearTimeout(tipTimerRef.current);
    };
  }, [collapsed]);

  const showRailTip = (el: HTMLElement, label: string, kbd?: string) => {
    if (!collapsed) return;
    if (tipTimerRef.current !== null) window.clearTimeout(tipTimerRef.current);
    const rect = el.getBoundingClientRect();
    const top = Math.round(rect.top + rect.height / 2);
    tipTimerRef.current = window.setTimeout(() => {
      setRailTip({ label, kbd, top });
    }, 110);
  };

  const hideRailTip = () => {
    if (tipTimerRef.current !== null) {
      window.clearTimeout(tipTimerRef.current);
      tipTimerRef.current = null;
    }
    setRailTip(null);
  };

  const hostMarker = (env: EnvTag) => activeSection === 'hosts' ? (
    <span className={`host-env-label is-${env}`}>
      {env === 'unknown' ? t('hosts.rowUnknown') : env.toUpperCase()}
    </span>
  ) : <span className={`env-dot env-dot-${env}`} />;

  return (
    <aside className={`sidebar ${collapsed ? 'is-minimal' : ''}`} data-section={activeSection} onMouseLeave={hideRailTip}>
      <div className="sidebar-top-row" data-tauri-drag-region>
        {!collapsed && (
          <>
            <div className="sidebar-brand-chip">
              <img
                className="sidebar-brand-logo"
                src="/flip-logo.png"
                alt="Flip"
                width={20}
                height={20}
                draggable={false}
              />
              <span>{t('app.name')}</span>
            </div>
            <IconButton
              label={t('nav.collapseSidebar')}
              title={t('nav.collapseSidebar')}
              onClick={onToggleCollapsed}
            >
              <PanelLeft size={15} strokeWidth={1.65} />
            </IconButton>
          </>
        )}
      </div>

      <div className="sidebar-quick-bar">
        <button
          type="button"
          className="sidebar-search-trigger"
          aria-label={`${t('tab.commandPalette')} (⌘K)`}
          title={collapsed ? undefined : t('tab.commandPalette')}
          onMouseEnter={(e) => showRailTip(e.currentTarget, t('tab.commandPalette'), '⌘K')}
          onMouseLeave={hideRailTip}
          onClick={() => {
            hideRailTip();
            onOpenPalette();
          }}
        >
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <Search size={13} strokeWidth={1.7} aria-hidden="true" />
            <span className="hide-when-minimal" aria-hidden={collapsed ? 'true' : undefined}>
              {t('nav.quickJump')}
            </span>
          </span>
          <kbd className="hide-when-minimal" aria-hidden={collapsed ? 'true' : undefined}>
            ⌘K
          </kbd>
        </button>
        <IconButton
          className="sidebar-new-btn"
          label={`${t('nav.newLocal')} (⌘T)`}
          title={collapsed ? undefined : `${t('nav.newLocal')} (⌘T)`}
          onMouseEnter={(e) => showRailTip(e.currentTarget, t('nav.newLocal'), '⌘T')}
          onMouseLeave={hideRailTip}
          onClick={() => {
            hideRailTip();
            onNewLocalTerminal();
          }}
        >
          <Plus size={15} strokeWidth={2} />
        </IconButton>
      </div>

      <nav className="sidebar-nav" aria-label={t('nav.workspace')}>
        <div className="sidebar-group-title">{t('nav.workspace')}</div>
        {navItems.map((item) => {
          const itemLabel =
            item.count !== undefined && item.count > 0
              ? `${t(item.labelKey)} (${item.count})`
              : t(item.labelKey);
          return (
            <button
              key={item.id}
              type="button"
              className={`nav-item ${activeSection === item.id ? 'active' : ''}`}
              aria-label={itemLabel}
              title={collapsed ? undefined : t(item.labelKey)}
              onMouseEnter={(e) =>
                showRailTip(
                  e.currentTarget,
                  t(item.labelKey),
                  item.count && item.count > 0 ? String(item.count) : undefined,
                )
              }
              onMouseLeave={hideRailTip}
              onClick={() => {
                hideRailTip();
                onSelectSection(item.id);
              }}
            >
              <span className="nav-icon" aria-hidden="true">
                {item.icon}
              </span>
              <span className="nav-label hide-when-minimal" aria-hidden={collapsed ? 'true' : undefined}>
                {t(item.labelKey)}
              </span>
              {item.count !== undefined && item.count > 0 && (
                <span
                  className="nav-count hide-when-minimal"
                  aria-hidden={collapsed ? 'true' : undefined}
                  style={item.countHighlight ? { color: 'var(--ui-ok)', opacity: 1 } : undefined}
                >
                  {item.count}
                </span>
              )}
            </button>
          );
        })}

        {!collapsed && favoriteHosts.length > 0 && (
          <>
            <button
              type="button"
              className="sidebar-group-title"
              style={{
                background: 'none',
                border: 'none',
                width: '100%',
                textAlign: 'left',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                cursor: 'pointer',
              }}
              onClick={() => setFavsCollapsed((v) => !v)}
            >
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                <Star size={10} fill="currentColor" style={{ color: 'var(--ui-warn)' }} />
                {t('hosts.favorites')} ({favoriteHosts.length})
              </span>
              <span>{favsCollapsed ? '+' : '−'}</span>
            </button>
            {!favsCollapsed &&
              favoriteHosts.map((host) => {
                const env = inferHostEnv(host);
                return (
                  <button
                    key={host.id}
                    type="button"
                    className="sidebar-quick-host"
                    title={`${host.label} (${host.address}:${host.port})${host.purpose ? ` · ${host.purpose}` : ''}`}
                    onClick={() => onQuickConnectHost(host)}
                  >
                    {hostMarker(env)}
                    <span className="sidebar-quick-host-label">{host.label}</span>
                    <Star
                      size={10}
                      fill="currentColor"
                      style={{ color: 'var(--ui-warn)', flexShrink: 0 }}
                    />
                  </button>
                );
              })}
          </>
        )}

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
                  {hostMarker(env)}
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
            aria-label={
              vault.warning ?? (vault.unlocked ? t('nav.vaultUnlocked') : t('nav.vaultLocked'))
            }
            onClick={() => {
              hideRailTip();
              onOpenSettings('security');
            }}
            onMouseEnter={(e) =>
              showRailTip(
                e.currentTarget,
                vault.warning ?? (vault.unlocked ? t('nav.vaultUnlocked') : t('nav.vaultLocked')),
              )
            }
            onMouseLeave={hideRailTip}
            title={
              collapsed
                ? undefined
                : (vault.warning ??
                  (vault.unlocked ? t('nav.vaultUnlocked') : t('nav.vaultLocked')))
            }
          >
            <span className="vault-dot" aria-hidden="true" />
            <span className="hide-when-minimal" aria-hidden={collapsed ? 'true' : undefined}>
              {vault.unlocked ? 'Vault' : t('nav.vaultLocked')}
            </span>
          </button>
          <button
            type="button"
            className="vault-pill"
            aria-label={mcpEnabled ? 'MCP Server: ON' : 'MCP Server: OFF'}
            onClick={() => {
              hideRailTip();
              onOpenSettings('mcp');
            }}
            onMouseEnter={(e) =>
              showRailTip(e.currentTarget, mcpEnabled ? 'MCP Server: ON' : 'MCP Server: OFF')
            }
            onMouseLeave={hideRailTip}
            title={collapsed ? undefined : mcpEnabled ? 'MCP Server: ON' : 'MCP Server: OFF'}
          >
            <Cpu
              size={12}
              strokeWidth={1.7}
              aria-hidden="true"
              style={{ color: mcpEnabled ? 'var(--ui-mcp)' : 'var(--ui-text-muted)' }}
            />
            <span className="hide-when-minimal" aria-hidden={collapsed ? 'true' : undefined}>
              MCP
            </span>
          </button>
        </div>

        <button
          type="button"
          className="nav-item"
          aria-label={`${t('nav.settings')} (⌘,)`}
          title={collapsed ? undefined : `${t('nav.settings')} (⌘,)`}
          onMouseEnter={(e) => showRailTip(e.currentTarget, t('nav.settings'), '⌘,')}
          onMouseLeave={hideRailTip}
          onClick={() => {
            hideRailTip();
            onOpenSettings('appearance');
          }}
        >
          <span className="nav-icon" aria-hidden="true">
            <Settings size={15} strokeWidth={1.65} />
          </span>
          <span className="nav-label hide-when-minimal" aria-hidden={collapsed ? 'true' : undefined}>
            {t('nav.settings')}
          </span>
          <span className="nav-count hide-when-minimal" aria-hidden={collapsed ? 'true' : undefined}>
            ⌘,
          </span>
        </button>
      </div>

      {collapsed && railTip && (
        <div className="rail-tooltip" style={{ top: railTip.top }} role="tooltip">
          <span>{railTip.label}</span>
          {railTip.kbd && <kbd>{railTip.kbd}</kbd>}
        </div>
      )}
    </aside>
  );
};

export const Sidebar = React.memo(SidebarInner);
Sidebar.displayName = 'Sidebar';
