import React from 'react';
import type { SessionInfo, TabState } from '../types';
import type { I18nKey } from '../lib/i18n';
import { collectPanes } from '../state/workspace';

interface TabBarProps {
  tabs: TabState[];
  activeTabId: string;
  sessions: Record<string, SessionInfo>;
  sidebarCollapsed: boolean;
  t: (key: I18nKey) => string;
  onSelectTab: (tabId: string) => void;
  onCloseTab: (tabId: string) => void;
  onNewTab: () => void;
  onSplitRight: () => void;
  onSplitDown: () => void;
  onToggleSidebar: () => void;
  onOpenPalette: () => void;
}

export const TabBar: React.FC<TabBarProps> = ({
  tabs,
  activeTabId,
  sessions,
  sidebarCollapsed,
  t,
  onSelectTab,
  onCloseTab,
  onNewTab,
  onSplitRight,
  onSplitDown,
  onToggleSidebar,
  onOpenPalette,
}) => {
  return (
    <header className="tabbar">
      <div className="tabbar-left">
        <button
          className="icon-btn"
          title={t('palette.toggleSidebar')}
          onClick={onToggleSidebar}
        >
          {sidebarCollapsed ? '◧' : '◨'}
        </button>

        <div className="tabs-strip" role="tablist">
          {tabs.map((tab) => {
            const panes = collectPanes(tab.root);
            const activePane = panes.find((p) => p.id === tab.activePaneId) ?? panes[0];
            const info = activePane ? sessions[activePane.sessionId] : undefined;
            const status = info?.state ?? 'running';
            const isActive = tab.id === activeTabId;

            return (
              <div
                key={tab.id}
                role="tab"
                aria-selected={isActive}
                className={`tab-item ${isActive ? 'active' : ''}`}
                onClick={() => onSelectTab(tab.id)}
              >
                <span className={`status-dot status-${status}`} />
                {tab.mcpClientName && (
                  <span
                    className="tab-mcp-badge"
                    title={`MCP: ${tab.mcpClientName}`}
                  >
                    {t('tab.mcpBadge')}
                  </span>
                )}
                <span className="tab-title">{tab.title}</span>
                {panes.length > 1 && (
                  <span className="tab-pane-count">{panes.length}</span>
                )}
                <button
                  className="tab-close-btn"
                  title={t('tab.close')}
                  onClick={(e) => {
                    e.stopPropagation();
                    onCloseTab(tab.id);
                  }}
                >
                  ✕
                </button>
              </div>
            );
          })}
          <button className="icon-btn tab-new-btn" title={t('tab.new')} onClick={onNewTab}>
            +
          </button>
        </div>
      </div>

      <div className="tabbar-actions">
        <button className="icon-btn" title={t('tab.splitRight')} onClick={onSplitRight}>
          ⫿
        </button>
        <button className="icon-btn" title={t('tab.splitDown')} onClick={onSplitDown}>
          ⊟
        </button>
        <button className="palette-trigger" onClick={onOpenPalette}>
          <span>{t('tab.commandPalette')}</span>
          <kbd>⌘K</kbd>
        </button>
      </div>
    </header>
  );
};
