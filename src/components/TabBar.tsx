import React, { useCallback, useEffect, useRef, useState } from 'react';
import { IconButton } from './ui/Controls';
import {
  AlertTriangle,
  Bell,
  Columns2,
  Inbox,
  LayoutGrid,
  Maximize2,
  Minimize2,
  PanelLeft,
  PictureInPicture2,
  Pin,
  Plus,
  Radio,
  Rows2,
  Search,
  Send,
  ShieldAlert,
  Sparkles,
  Trash2,
  Ungroup,
  X,
} from 'lucide-react';
import type { EnvTag, SessionInfo, SplitDropPlacement, TabState, WorkspacePresetRecord } from '../types';
import type { I18nKey } from '../lib/i18n';
import type { ArmedCloseState } from '../lib/closeGuard';
import { hitTestTabDragTarget } from '../lib/tabDragHitTest';
import { collectPanes } from '../state/workspace';
import { Drawer } from './ui/Dialog';
import { useAnimatedPresence, useRetainedValue } from '../lib/useAnimatedPresence';

interface TabBarProps {
  tabs: TabState[];
  activeTabId: string;
  sessions: Record<string, SessionInfo>;
  sidebarCollapsed: boolean;
  isActiveTabSplit: boolean;
  isActivePaneZoomed: boolean;
  broadcastMode?: 'off' | 'all' | 'selected';
  batchBarOpen?: boolean;
  presets?: WorkspacePresetRecord[];
  t: (key: I18nKey) => string;
  onSelectTab: (tabId: string) => void;
  onCloseTab: (tabId: string) => void;
  onCloseOtherTabs: (tabId: string) => void;
  onCloseTabsToRight?: (tabId: string) => void;
  onDuplicateTab?: (tabId: string) => void;
  onDetachTabToWindow?: (tabId: string) => void;
  onTogglePinTab?: (tabId: string) => void;
  onReopenClosedTab?: () => void;
  canReopenClosedTab?: boolean;
  onReorderTabs: (fromId: string, toId: string) => void;
  onRenameTab: (tabId: string, nextTitle: string) => void;
  onNewTab: () => void;
  onSplitRight: (tabId?: string) => void;
  onSplitDown: (tabId?: string) => void;
  onUnsplitTab?: (tabId: string) => void;
  onRotateSplit?: (tabId: string) => void;
  onEqualizeSplit?: (tabId: string) => void;
  onToggleSidebar: () => void;
  onToggleZoom: () => void;
  onCycleBroadcast?: () => void;
  onToggleBatchBar?: () => void;
  onSavePreset?: () => void;
  onLaunchPreset?: (preset: WorkspacePresetRecord) => void;
  onDeletePreset?: (id: string) => void;
  onOpenSftpForTab?: (tabId: string) => void;
  onOpenAiAssistant?: () => void;
  aiEnabled?: boolean;
  parkedCount?: number;
  parkedUrgentCount?: number;
  parkedDockOpen?: boolean;
  onToggleParkedDock?: () => void;
  pendingApprovalCount?: number;
  pendingApprovalUrgent?: boolean;
  approvalDrawerOpen?: boolean;
  onToggleApprovalDrawer?: () => void;
  hasPip?: boolean;
  onTogglePipActive?: () => void;
  onOpenPalette: () => void;
  onTabDragStart?: (tabId: string) => void;
  onTabDragEnd?: (tabId: string, handledInternally: boolean) => void;
  onTabDragHoverPane?: (
    hover: { targetTabId: string; targetPaneId: string; placement: SplitDropPlacement } | null,
  ) => void;
  onTabDropToSplit?: (
    targetTabId: string,
    sourceTabId: string,
    targetPaneId: string,
    placement: SplitDropPlacement,
  ) => void;
  onTabDragOutsideChange?: (outside: boolean) => void;
  armedClose?: ArmedCloseState | null;
  onConfirmArmedClose?: () => void;
  onCancelArmedClose?: () => void;
  onBlockedPinnedClose?: (tab: TabState) => void;
}

const TabBarInner: React.FC<TabBarProps> = ({
  tabs,
  activeTabId,
  sessions,
  sidebarCollapsed,
  isActiveTabSplit,
  isActivePaneZoomed,
  broadcastMode = 'off',
  batchBarOpen = false,
  presets = [],
  t,
  onSelectTab,
  onCloseTab,
  onCloseOtherTabs,
  onCloseTabsToRight,
  onDuplicateTab,
  onDetachTabToWindow,
  onTogglePinTab,
  onReopenClosedTab,
  canReopenClosedTab = false,
  onReorderTabs,
  onRenameTab,
  onNewTab,
  onSplitRight,
  onSplitDown,
  onUnsplitTab,
  onRotateSplit,
  onEqualizeSplit,
  onToggleSidebar,
  onToggleZoom,
  onCycleBroadcast,
  onToggleBatchBar,
  onSavePreset,
  onLaunchPreset,
  onDeletePreset,
  onOpenSftpForTab,
  onOpenAiAssistant,
  aiEnabled = false,
  parkedCount = 0,
  parkedUrgentCount = 0,
  parkedDockOpen = false,
  onToggleParkedDock,
  pendingApprovalCount = 0,
  pendingApprovalUrgent = false,
  approvalDrawerOpen = false,
  onToggleApprovalDrawer,
  hasPip = false,
  onTogglePipActive,
  onOpenPalette,
  onTabDragStart,
  onTabDragEnd,
  onTabDragHoverPane,
  onTabDropToSplit,
  onTabDragOutsideChange,
  armedClose = null,
  onConfirmArmedClose,
  onCancelArmedClose,
  onBlockedPinnedClose,
}) => {
  const [dragTabId, setDragTabId] = useState<string | null>(null);
  const [dragOverId, setDragOverId] = useState<string | null>(null);
  const [pointerDragGhost, setPointerDragGhost] = useState<{
    tabId: string;
    title: string;
    envTag?: EnvTag | null;
    x: number;
    y: number;
  } | null>(null);
  const suppressNextClickRef = useRef<number>(0);
  const [editingTabId, setEditingTabId] = useState<string | null>(null);
  const [editValue, setEditValue] = useState('');
  const [ctxMenu, setCtxMenu] = useState<{ tabId: string; x: number; y: number } | null>(null);
  const [presetsPos, setPresetsPos] = useState<{ x: number; y: number } | null>(null);
  const [fadeLeft, setFadeLeft] = useState(false);
  const [fadeRight, setFadeRight] = useState(false);
  const stripRef = useRef<HTMLDivElement | null>(null);
  const tabElRefs = useRef<Map<string, HTMLDivElement>>(new Map());
  const [pillLeft, setPillLeft] = useState<number>(12);
  const renameInputRef = useRef<HTMLInputElement | null>(null);
  const renameCancelledRef = useRef(false);
  const dropHandledRef = useRef(false);

  const pointerDragCallbacksRef = useRef({
    onReorderTabs,
    onTabDragStart,
    onTabDragEnd,
    onTabDragHoverPane,
    onTabDropToSplit,
    onTabDragOutsideChange,
  });
  pointerDragCallbacksRef.current = {
    onReorderTabs,
    onTabDragStart,
    onTabDragEnd,
    onTabDragHoverPane,
    onTabDropToSplit,
    onTabDragOutsideChange,
  };

  const startTabPointerDrag = useCallback(
    (
      e: React.PointerEvent<HTMLDivElement>,
      tabId: string,
      title: string,
      envTag: EnvTag | null | undefined,
    ) => {
      if (e.button !== 0 || editingTabId === tabId) return;
      const target = e.target as HTMLElement | null;
      if (target?.closest('button, input')) return;

      const startX = e.clientX;
      const startY = e.clientY;
      let active = false;
      let lastHit: ReturnType<typeof hitTestTabDragTarget> = { kind: 'none' };
      let lastPaneHoverKey = '';
      let lastOutside = false;

      const cleanup = () => {
        window.removeEventListener('pointermove', onMove, true);
        window.removeEventListener('pointerup', onUp, true);
        window.removeEventListener('pointercancel', onCancel, true);
        window.removeEventListener('keydown', onKeyDown, true);
        window.removeEventListener('blur', onCancel);
        document.body.style.userSelect = '';
        document.body.classList.remove('is-flip-dragging');
        setPointerDragGhost(null);
        setDragTabId(null);
        setDragOverId(null);
        pointerDragCallbacksRef.current.onTabDragHoverPane?.(null);
        pointerDragCallbacksRef.current.onTabDragOutsideChange?.(false);
      };

      const onMove = (ev: PointerEvent) => {
        const dx = ev.clientX - startX;
        const dy = ev.clientY - startY;
        if (!active) {
          if (Math.hypot(dx, dy) < 6) return;
          active = true;
          suppressNextClickRef.current = Date.now() + 250;
          document.body.style.userSelect = 'none';
          document.body.classList.add('is-flip-dragging');
          window.getSelection()?.removeAllRanges();
          setDragTabId(tabId);
          pointerDragCallbacksRef.current.onTabDragStart?.(tabId);
        }

        setPointerDragGhost({
          tabId,
          title,
          envTag,
          x: ev.clientX,
          y: ev.clientY,
        });

        const hit = hitTestTabDragTarget(ev.clientX, ev.clientY, tabId);
        lastHit = hit;

        if (hit.kind === 'tab' && hit.targetTabId !== tabId) {
          setDragOverId(hit.targetTabId);
        } else {
          setDragOverId(null);
        }

        const nextPaneHoverKey =
          hit.kind === 'pane' ? `${hit.targetTabId}|${hit.targetPaneId}|${hit.placement}` : '';
        if (nextPaneHoverKey !== lastPaneHoverKey) {
          lastPaneHoverKey = nextPaneHoverKey;
          pointerDragCallbacksRef.current.onTabDragHoverPane?.(
            hit.kind === 'pane'
              ? {
                  targetTabId: hit.targetTabId,
                  targetPaneId: hit.targetPaneId,
                  placement: hit.placement,
                }
              : null,
          );
        }

        const nextOutside = hit.kind === 'outside';
        if (nextOutside !== lastOutside) {
          lastOutside = nextOutside;
          pointerDragCallbacksRef.current.onTabDragOutsideChange?.(nextOutside);
        }
      };

      const onUp = (ev: PointerEvent) => {
        if (!active) {
          cleanup();
          return;
        }
        suppressNextClickRef.current = Date.now() + 250;
        const finalHit = hitTestTabDragTarget(ev.clientX, ev.clientY, tabId);
        const resolvedHit = finalHit.kind !== 'none' ? finalHit : lastHit;
        cleanup();

        if (resolvedHit.kind === 'tab' && resolvedHit.targetTabId !== tabId) {
          pointerDragCallbacksRef.current.onReorderTabs(tabId, resolvedHit.targetTabId);
          pointerDragCallbacksRef.current.onTabDragEnd?.(tabId, true);
        } else if (
          resolvedHit.kind === 'pane' &&
          resolvedHit.targetTabId !== tabId &&
          pointerDragCallbacksRef.current.onTabDropToSplit
        ) {
          pointerDragCallbacksRef.current.onTabDropToSplit(
            resolvedHit.targetTabId,
            tabId,
            resolvedHit.targetPaneId,
            resolvedHit.placement,
          );
          pointerDragCallbacksRef.current.onTabDragEnd?.(tabId, true);
        } else {
          pointerDragCallbacksRef.current.onTabDragEnd?.(tabId, false);
        }
      };

      const onCancel = () => {
        const wasActive = active;
        cleanup();
        if (wasActive) {
          pointerDragCallbacksRef.current.onTabDragEnd?.(tabId, true);
        }
      };

      const onKeyDown = (ev: KeyboardEvent) => {
        if (ev.key === 'Escape') {
          ev.preventDefault();
          onCancel();
        }
      };

      window.addEventListener('pointermove', onMove, true);
      window.addEventListener('pointerup', onUp, true);
      window.addEventListener('pointercancel', onCancel, true);
      window.addEventListener('keydown', onKeyDown, true);
      window.addEventListener('blur', onCancel);
    },
    [editingTabId],
  );

  const updateScrollFades = useCallback(() => {
    const el = stripRef.current;
    if (!el) return;
    setFadeLeft(el.scrollLeft > 4);
    setFadeRight(el.scrollLeft + el.clientWidth < el.scrollWidth - 4);
  }, []);

  useEffect(() => {
    updateScrollFades();
    const el = stripRef.current;
    if (!el) return;
    const ro = new ResizeObserver(updateScrollFades);
    ro.observe(el);
    return () => ro.disconnect();
  }, [tabs.length, sidebarCollapsed, updateScrollFades]);

  useEffect(() => {
    const el = stripRef.current;
    if (!el) return;
    const activeEl = el.querySelector<HTMLElement>('.tab-item.active');
    activeEl?.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'nearest' });
    const tmr = window.setTimeout(updateScrollFades, 180);
    return () => window.clearTimeout(tmr);
  }, [activeTabId, tabs.length, updateScrollFades]);

  useEffect(() => {
    if (!ctxMenu && !presetsPos) return;
    const close = () => {
      setCtxMenu(null);
      setPresetsPos(null);
    };
    window.addEventListener('blur', close);
    return () => {
      window.removeEventListener('blur', close);
    };
  }, [ctxMenu, presetsPos]);

  useEffect(() => {
    if (editingTabId) {
      renameCancelledRef.current = false;
      requestAnimationFrame(() => {
        renameInputRef.current?.focus();
        renameInputRef.current?.select();
      });
    }
  }, [editingTabId]);

  useEffect(() => {
    if (!armedClose) return;
    const updateAnchor = () => {
      const targetEl = tabElRefs.current.get(armedClose.tabId);
      if (!targetEl) {
        setPillLeft(12);
        return;
      }
      const rect = targetEl.getBoundingClientRect();
      const maxLeft = Math.max(12, window.innerWidth - 420);
      setPillLeft(Math.max(12, Math.min(rect.left, maxLeft)));
    };
    updateAnchor();
    window.addEventListener('resize', updateAnchor);
    return () => window.removeEventListener('resize', updateAnchor);
  }, [armedClose, tabs.length]);

  const startRename = (tab: TabState) => {
    renameCancelledRef.current = false;
    setEditingTabId(tab.id);
    setEditValue(tab.customTitle || tab.title);
  };

  const commitRename = (tabId: string) => {
    if (renameCancelledRef.current) return;
    renameCancelledRef.current = true;
    onRenameTab(tabId, editValue.trim());
    setEditingTabId(null);
  };

  const ctxTab = ctxMenu ? tabs.find((tb) => tb.id === ctxMenu.tabId) ?? null : null;
  const presetsPresence = useAnimatedPresence(Boolean(presetsPos && onSavePreset), { exitMs: 140 });
  const retainedPresetsPos = useRetainedValue(presetsPos, presetsPresence.mounted);
  const ctxMenuPresence = useAnimatedPresence(Boolean(ctxMenu && ctxTab), { exitMs: 140 });
  const retainedCtxMenu = useRetainedValue(ctxMenu, ctxMenuPresence.mounted);
  const retainedCtxTab = useRetainedValue(ctxTab, ctxMenuPresence.mounted);
  const ctxSession = retainedCtxTab
    ? (() => {
        const panes = collectPanes(retainedCtxTab.root);
        const activePane = panes.find((p) => p.id === retainedCtxTab.activePaneId) ?? panes[0];
        return activePane ? sessions[activePane.sessionId] : undefined;
      })()
    : undefined;

  return (
    <header
      className={`tabbar ${sidebarCollapsed ? 'with-tl-inset' : ''} ${pendingApprovalCount > 0 ? 'has-pending-approvals' : ''}`}
      data-tauri-drag-region
    >
      <div className="tabbar-left" data-tauri-drag-region>
        {sidebarCollapsed && (
          <IconButton
            label={t('nav.expandSidebar')}
            title={t('nav.expandSidebar')}
            onClick={onToggleSidebar}
          >
            <PanelLeft size={15} strokeWidth={1.65} />
          </IconButton>
        )}
        <div
          ref={stripRef}
          className={`tabs-strip ${fadeLeft ? 'has-fade-left' : ''} ${fadeRight ? 'has-fade-right' : ''}`}
          role="tablist"
          data-tauri-drag-region
          onScroll={updateScrollFades}
          onDragOver={(e) => {
            if (dragTabId) {
              e.preventDefault();
            }
          }}
          onDrop={(e) => {
            if (dragTabId) {
              e.preventDefault();
              dropHandledRef.current = true;
              const droppedId = dragTabId;
              setDragTabId(null);
              setDragOverId(null);
              onTabDragEnd?.(droppedId, true);
            }
          }}
          onWheel={(e) => {
            const el = stripRef.current;
            if (!el || el.scrollWidth <= el.clientWidth) return;
            if (Math.abs(e.deltaY) > Math.abs(e.deltaX)) {
              el.scrollLeft += e.deltaY;
              updateScrollFades();
            }
          }}
        >
          {tabs.map((tab, tabIdx) => {
            const panes = collectPanes(tab.root);
            const activePane = panes.find((p) => p.id === tab.activePaneId) ?? panes[0];
            const info = activePane ? sessions[activePane.sessionId] : undefined;
            const status = info?.state ?? 'running';
            const isActive = tab.id === activeTabId;
            const hasActiveTab = tabs.some((tb) => tb.id === activeTabId);
            const isTabStop = isActive || (!hasActiveTab && tabIdx === 0);
            const displayTitle = tab.customTitle || tab.title;
            const envTag = tab.envTag;
            const dotClass =
              status === 'failed'
                ? 'status-dot status-failed'
                : status === 'starting'
                  ? 'status-dot status-starting'
                  : status === 'exited' || status === 'closed'
                    ? 'status-dot status-exited'
                    : envTag
                      ? `env-dot env-dot-${envTag}`
                      : 'status-dot status-running';

            return (
              <div
                key={tab.id}
                ref={(el) => {
                  if (el) tabElRefs.current.set(tab.id, el);
                  else tabElRefs.current.delete(tab.id);
                }}
                role="tab"
                aria-selected={isActive}
                tabIndex={isTabStop ? 0 : -1}
                data-tab-id={tab.id}
                className={`tab-item ${isActive ? 'active' : ''} ${envTag === 'prod' ? 'is-env-prod' : ''} ${tab.pinned ? 'is-pinned' : ''} ${dragOverId === tab.id ? 'drag-over' : ''}`}
                onPointerDown={(e) => startTabPointerDrag(e, tab.id, displayTitle, envTag)}
                onDragStart={(e) => {
                  dropHandledRef.current = false;
                  setDragTabId(tab.id);
                  e.dataTransfer.effectAllowed = 'move';
                  e.dataTransfer.setData('application/x-flip-tab', tab.id);
                  e.dataTransfer.setData('text/plain', tab.customTitle || tab.title);
                  onTabDragStart?.(tab.id);
                }}
                onDragOver={(e) => {
                  e.preventDefault();
                  if (dragTabId && dragTabId !== tab.id) setDragOverId(tab.id);
                }}
                onDragLeave={() => {
                  if (dragOverId === tab.id) setDragOverId(null);
                }}
                onDrop={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  dropHandledRef.current = true;
                  const droppedId = dragTabId;
                  if (droppedId && droppedId !== tab.id) {
                    onReorderTabs(droppedId, tab.id);
                  }
                  setDragTabId(null);
                  setDragOverId(null);
                  if (droppedId) {
                    onTabDragEnd?.(droppedId, true);
                  }
                }}
                onDragEnd={() => {
                  const handled = dropHandledRef.current;
                  dropHandledRef.current = false;
                  setDragTabId(null);
                  setDragOverId(null);
                  onTabDragEnd?.(tab.id, handled);
                }}
                onClick={() => {
                  if (Date.now() < suppressNextClickRef.current) return;
                  onSelectTab(tab.id);
                }}
                onKeyDown={(e) => {
                  if (editingTabId === tab.id || e.target !== e.currentTarget) return;
                  if (e.metaKey || e.ctrlKey) return;
                  if (e.altKey && e.shiftKey && (e.key === 'ArrowLeft' || e.key === 'ArrowRight')) {
                    e.preventDefault();
                    const delta = e.key === 'ArrowLeft' ? -1 : 1;
                    const targetIdx = tabIdx + delta;
                    if (targetIdx >= 0 && targetIdx < tabs.length) {
                      onReorderTabs(tab.id, tabs[targetIdx].id);
                      requestAnimationFrame(() => {
                        tabElRefs.current.get(tab.id)?.focus();
                      });
                    }
                    return;
                  }
                  if (e.altKey || e.shiftKey) return;
                  if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
                    e.preventDefault();
                    if (tabs.length <= 1) return;
                    const delta = e.key === 'ArrowLeft' ? -1 : 1;
                    const nextTab = tabs[(tabIdx + delta + tabs.length) % tabs.length];
                    onSelectTab(nextTab.id);
                    tabElRefs.current.get(nextTab.id)?.focus();
                  } else if (e.key === 'Home') {
                    e.preventDefault();
                    const firstTab = tabs[0];
                    if (firstTab) {
                      onSelectTab(firstTab.id);
                      tabElRefs.current.get(firstTab.id)?.focus();
                    }
                  } else if (e.key === 'End') {
                    e.preventDefault();
                    const lastTab = tabs[tabs.length - 1];
                    if (lastTab) {
                      onSelectTab(lastTab.id);
                      tabElRefs.current.get(lastTab.id)?.focus();
                    }
                  } else if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onSelectTab(tab.id);
                  }
                }}
                onMouseDown={(e) => {
                  // Middle-click closes tab (blocked on pinned tabs)
                  if (e.button === 1) {
                    e.preventDefault();
                    if (tab.pinned) {
                      onBlockedPinnedClose?.(tab);
                    } else {
                      onCloseTab(tab.id);
                    }
                  }
                }}
                onDoubleClick={(e) => {
                  e.stopPropagation();
                  startRename(tab);
                }}
                onContextMenu={(e) => {
                  e.preventDefault();
                  setCtxMenu({
                    tabId: tab.id,
                    x: Math.max(8, Math.min(e.clientX, window.innerWidth - 205)),
                    y: Math.max(8, Math.min(e.clientY + 4, window.innerHeight - 190)),
                  });
                }}
              >
                <span className={dotClass} />
                {tab.pinned && <Pin size={10} strokeWidth={2} className="tab-pin-icon" />}
                {tab.mcpClientName && (
                  <span
                    className="tab-mcp-badge"
                    title={`MCP: ${tab.mcpClientName}`}
                  >
                    {t('tab.mcpBadge')}
                  </span>
                )}
                {envTag === 'prod' && (
                  <span className="tab-prod-badge">{t('tab.prodBadge')}</span>
                )}
                {info?.tmuxBinding && (
                  <span
                    className="tab-mcp-badge"
                    title={`tmux: ${info.tmuxBinding.sessionName}${info.tmuxBinding.readOnly ? ' (RO -r)' : ''}`}
                  >
                    tmux{info.tmuxBinding.readOnly ? ' RO' : ''}
                  </span>
                )}
                {editingTabId === tab.id ? (
                  <input
                    ref={renameInputRef}
                    className="tab-rename-input"
                    value={editValue}
                    onClick={(e) => e.stopPropagation()}
                    onChange={(e) => setEditValue(e.target.value)}
                    onBlur={() => commitRename(tab.id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        commitRename(tab.id);
                      } else if (e.key === 'Escape') {
                        e.preventDefault();
                        renameCancelledRef.current = true;
                        setEditingTabId(null);
                      }
                    }}
                  />
                ) : (
                  <span className="tab-title">{displayTitle}</span>
                )}
                {panes.length > 1 && (
                  <span className="tab-pane-count">{panes.length}</span>
                )}
                {!isActive && tab.bgAlert && (
                  <span
                    className={`tab-bg-badge tone-${tab.bgAlert}`}
                    title={tab.bgAlert === 'bell' ? 'Bell' : tab.bgAlert === 'err' ? 'Command failed' : 'Command finished'}
                  >
                    {tab.bgAlert === 'bell' ? <Bell size={9} /> : null}
                  </span>
                )}
                {!isActive && !tab.bgAlert && tab.unreadActivity && (
                  <span className="tab-unread-dot" />
                )}
                {!tab.pinned && (
                  <button
                    type="button"
                    className="tab-close-btn"
                    title={t('tab.close')}
                    onClick={(e) => {
                      e.stopPropagation();
                      onCloseTab(tab.id);
                    }}
                  >
                    <X size={11} strokeWidth={2} />
                  </button>
                )}
              </div>
            );
          })}
          <IconButton
            label={t('tab.new')}
            className="icon-btn tab-new-btn"
            title={t('tab.new')}
            onClick={onNewTab}
          >
            <Plus size={14} strokeWidth={1.8} />
          </IconButton>
        </div>
      </div>

      <div className="tabbar-actions">
          <button
            type="button"
            className="icon-btn"
            title={t('tab.splitRight')}
            onClick={() => onSplitRight()}
          >
            <Columns2 size={14} strokeWidth={1.65} />
          </button>
          <button
            type="button"
            className="icon-btn"
            title={t('tab.splitDown')}
            onClick={() => onSplitDown()}
          >
            <Rows2 size={14} strokeWidth={1.65} />
          </button>
        {(isActiveTabSplit || broadcastMode !== 'off') && onCycleBroadcast && (
          <IconButton
            label={`${t('broadcast.title')} (${broadcastMode === 'all' ? t('broadcast.all') : broadcastMode === 'selected' ? t('broadcast.selected') : t('broadcast.off')})`}
            className={`icon-btn ${broadcastMode !== 'off' ? 'is-broadcast-active' : ''}`}
            title={`${t('broadcast.title')} (${broadcastMode === 'all' ? t('broadcast.all') : broadcastMode === 'selected' ? t('broadcast.selected') : t('broadcast.off')})`}
            onClick={onCycleBroadcast}
          >
            <Radio size={14} strokeWidth={1.7} />
          </IconButton>
        )}
        {onToggleBatchBar && (
          <IconButton
            label={t('batch.shortcutHint')}
            className={`icon-btn ${batchBarOpen ? 'is-active' : ''}`}
            title={t('batch.shortcutHint')}
            onClick={onToggleBatchBar}
          >
            <Send size={13} strokeWidth={1.7} />
          </IconButton>
        )}
        {(isActiveTabSplit || isActivePaneZoomed) && (
          <button
            type="button"
            className={`icon-btn ${isActivePaneZoomed ? 'is-active' : ''}`}
            title={isActivePaneZoomed ? t('tab.unzoomPane') : t('tab.zoomPane')}
            onClick={onToggleZoom}
          >
            {isActivePaneZoomed ? (
              <Minimize2 size={14} strokeWidth={1.65} />
            ) : (
              <Maximize2 size={14} strokeWidth={1.65} />
            )}
          </button>
        )}
        {isActiveTabSplit && onUnsplitTab && activeTabId && (
          <IconButton
            label={t('tab.unsplitAll')}
            className="icon-btn"
            title={t('tab.unsplitAll')}
            onClick={() => onUnsplitTab(activeTabId)}
          >
            <Ungroup size={14} strokeWidth={1.65} />
          </IconButton>
        )}
        {onSavePreset && (
          <button
            type="button"
            className={`icon-btn ${presetsPos ? 'is-active' : ''}`}
            title={t('presets.title')}
            onMouseDown={(e) => e.stopPropagation()}
            onClick={(e) => {
              e.stopPropagation();
              setCtxMenu(null);
              if (presetsPos) {
                setPresetsPos(null);
              } else {
                const rect = e.currentTarget.getBoundingClientRect();
                setPresetsPos({
                  x: Math.max(8, Math.min(rect.right - 236, window.innerWidth - 244)),
                  y: Math.max(8, Math.min(rect.bottom + 6, window.innerHeight - 240)),
                });
              }
            }}
          >
            <LayoutGrid size={14} strokeWidth={1.65} />
          </button>
        )}
        {parkedCount > 0 && onToggleParkedDock && (
          <button
            type="button"
            className={`tabbar-parked-pill ${parkedDockOpen ? 'is-active' : ''} ${parkedUrgentCount > 0 ? 'has-urgent' : ''}`}
            title={`${t('park.title')} (⌃⇧↓ / ⇧⌘U)`}
            onClick={onToggleParkedDock}
          >
            <Inbox size={12} strokeWidth={1.8} />
            <span className="tabular-nums">{parkedCount}</span>
          </button>
        )}
        {pendingApprovalCount > 0 && onToggleApprovalDrawer && (
          <button
            type="button"
            className={`tabbar-approval-pill ${approvalDrawerOpen ? 'is-active' : ''} ${pendingApprovalUrgent ? 'has-urgent' : ''}`}
            title={t('aiOps.openDrawer')}
            aria-label={`${t('aiOps.pendingPill')} ${pendingApprovalCount}`}
            aria-expanded={approvalDrawerOpen}
            onClick={onToggleApprovalDrawer}
          >
            <ShieldAlert size={12} strokeWidth={1.85} aria-hidden="true" />
            <span>{t('aiOps.pendingPill')}</span>
            <span className="tabbar-approval-count tabular-nums">{pendingApprovalCount}</span>
          </button>
        )}
        {onTogglePipActive && (
          <IconButton
            label={`${t('pip.toggle')} (⌃⌘P)`}
            className={`icon-btn ${hasPip ? 'is-active' : ''}`}
            title={`${t('pip.toggle')} (⌃⌘P)`}
            onClick={onTogglePipActive}
          >
            <PictureInPicture2 size={13} strokeWidth={1.7} />
          </IconButton>
        )}
        {onOpenAiAssistant && (
          <IconButton
            label={`${t('palette.aiAssistant')} (⌘I)`}
            className={`icon-btn ${aiEnabled ? 'is-active' : ''}`}
            title={`${t('palette.aiAssistant')} (⌘I)`}
            onClick={onOpenAiAssistant}
          >
            <Sparkles size={13} strokeWidth={1.7} />
          </IconButton>
        )}
        <button
          type="button"
          className="palette-trigger"
          aria-label={t('tab.commandPalette')}
          title={t('tab.commandPalette')}
          onClick={onOpenPalette}
        >
          <Search size={12} strokeWidth={1.8} aria-hidden="true" />
          <kbd>⌘K</kbd>
        </button>
      </div>

      {presetsPresence.mounted && retainedPresetsPos && onSavePreset && (
        <Drawer
          open={Boolean(presetsPos && onSavePreset)}
          externalPhase={presetsPresence.phase}
          onClose={() => setPresetsPos(null)}
          modal={false}
          closeOnClickOutside
          autoFocus={false}
          restoreFocus={false}
          ariaLabel={t('presets.title')}
          className="ui-ctx-menu anim-popover"
          style={{ left: retainedPresetsPos.x, top: retainedPresetsPos.y, minWidth: 236 }}
        >
          <button
            type="button"
            className="ui-ctx-item"
            onClick={() => {
              setPresetsPos(null);
              onSavePreset();
            }}
          >
            <span>+ {t('presets.saveCurrent')}</span>
          </button>
          <div className="ui-ctx-sep" />
          {presets.length === 0 ? (
            <div className="muted-text" style={{ padding: '6px 9px', fontSize: 11.5 }}>
              {t('presets.empty')}
            </div>
          ) : (
            presets.map((p) => (
              <div key={p.id} className="ui-ctx-item" style={{ padding: '4px 6px' }}>
                <button
                  type="button"
                  className="btn-ghost btn-xs"
                  style={{ flex: 1, textAlign: 'left', color: 'var(--ui-text)' }}
                  onClick={() => {
                    setPresetsPos(null);
                    onLaunchPreset?.(p);
                  }}
                >
                  {p.name}
                </button>
                {onDeletePreset && (
                  <button
                    type="button"
                    className="btn-ghost btn-xs text-danger"
                    onClick={() => onDeletePreset(p.id)}
                  >
                    <Trash2 size={11} />
                  </button>
                )}
              </div>
            ))
          )}
        </Drawer>
      )}

      {ctxMenuPresence.mounted && retainedCtxMenu && retainedCtxTab && (
        <Drawer
          open={Boolean(ctxMenu && ctxTab)}
          externalPhase={ctxMenuPresence.phase}
          onClose={() => setCtxMenu(null)}
          modal={false}
          closeOnClickOutside
          autoFocus={false}
          restoreFocus={false}
          ariaLabel={retainedCtxTab.customTitle || retainedCtxTab.title}
          className="ui-ctx-menu anim-popover"
          style={{ left: retainedCtxMenu.x, top: retainedCtxMenu.y }}
        >
          <button
            type="button"
            className="ui-ctx-item"
            onClick={() => {
              onSelectTab(retainedCtxTab.id);
              onSplitRight(retainedCtxTab.id);
              setCtxMenu(null);
            }}
          >
            <span>{t('tab.splitRight')}</span>
            <kbd>⌘D</kbd>
          </button>
          <button
            type="button"
            className="ui-ctx-item"
            onClick={() => {
              onSelectTab(retainedCtxTab.id);
              onSplitDown(retainedCtxTab.id);
              setCtxMenu(null);
            }}
          >
            <span>{t('tab.splitDown')}</span>
            <kbd>⌘⇧D</kbd>
          </button>
          {collectPanes(retainedCtxTab.root).length > 1 && (
            <>
              {onUnsplitTab && (
                <button
                  type="button"
                  className="ui-ctx-item"
                  onClick={() => {
                    onUnsplitTab(retainedCtxTab.id);
                    setCtxMenu(null);
                  }}
                >
                  <span>{t('tab.unsplitAll')}</span>
                </button>
              )}
              {onRotateSplit && (
                <button
                  type="button"
                  className="ui-ctx-item"
                  onClick={() => {
                    onRotateSplit(retainedCtxTab.id);
                    setCtxMenu(null);
                  }}
                >
                  <span>{t('tab.rotateSplit')}</span>
                </button>
              )}
              {onEqualizeSplit && (
                <button
                  type="button"
                  className="ui-ctx-item"
                  onClick={() => {
                    onEqualizeSplit(retainedCtxTab.id);
                    setCtxMenu(null);
                  }}
                >
                  <span>{t('tab.equalizeSplit')}</span>
                </button>
              )}
            </>
          )}
          <button
            type="button"
            className="ui-ctx-item"
            onClick={() => {
              startRename(retainedCtxTab);
              setCtxMenu(null);
            }}
          >
            <span>{t('tab.rename')}</span>
          </button>
          {onDuplicateTab && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                onDuplicateTab(retainedCtxTab.id);
                setCtxMenu(null);
              }}
            >
              <span>{t('tab.duplicate')}</span>
            </button>
          )}
          {onDetachTabToWindow && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                onDetachTabToWindow(retainedCtxTab.id);
                setCtxMenu(null);
              }}
            >
              <span>{t('tab.detachWindow')}</span>
            </button>
          )}
          {onTogglePinTab && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                onTogglePinTab(retainedCtxTab.id);
                setCtxMenu(null);
              }}
            >
              <span>{retainedCtxTab.pinned ? t('tab.unpin') : t('tab.pin')}</span>
            </button>
          )}
          {ctxSession?.kind === 'ssh' && ctxSession.hostId && onOpenSftpForTab && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                onOpenSftpForTab(retainedCtxTab.id);
                setCtxMenu(null);
              }}
            >
              <span>{t('tab.openSftpHere')}</span>
            </button>
          )}
          {canReopenClosedTab && onReopenClosedTab && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                onReopenClosedTab();
                setCtxMenu(null);
              }}
            >
              <span>{t('tab.reopenClosed')}</span>
              <kbd>⌘⇧T</kbd>
            </button>
          )}
          <div className="ui-ctx-sep" />
          {tabs.length > 1 && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                onCloseOtherTabs(retainedCtxTab.id);
                setCtxMenu(null);
              }}
            >
              <span>{t('tab.closeOthers')}</span>
            </button>
          )}
          {onCloseTabsToRight && tabs.findIndex((tb) => tb.id === retainedCtxTab.id) < tabs.length - 1 && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                onCloseTabsToRight(retainedCtxTab.id);
                setCtxMenu(null);
              }}
            >
              <span>{t('tab.closeRight')}</span>
            </button>
          )}
          <button
            type="button"
            className="ui-ctx-item is-danger"
            onClick={() => {
              if (retainedCtxTab.pinned) {
                onBlockedPinnedClose?.(retainedCtxTab);
              } else {
                onCloseTab(retainedCtxTab.id);
              }
              setCtxMenu(null);
            }}
          >
            <span>{t('tab.close')}</span>
          </button>
        </Drawer>
      )}

      {pointerDragGhost && (
        <div
          className="tab-drag-floating-ghost"
          style={{ left: pointerDragGhost.x, top: pointerDragGhost.y }}
          aria-hidden="true"
        >
          {pointerDragGhost.envTag && (
            <span className={`env-dot env-dot-${pointerDragGhost.envTag}`} />
          )}
          {pointerDragGhost.envTag === 'prod' && <span className="tab-prod-badge">PROD</span>}
          <span>{pointerDragGhost.title}</span>
        </div>
      )}

      {armedClose && (
        <div
          className="tab-close-confirm-pill"
          role="status"
          aria-live="polite"
          style={{ left: pillLeft }}
          onClick={(e) => e.stopPropagation()}
        >
          <AlertTriangle size={14} className="tab-close-confirm-icon" />
          <span className="tab-close-confirm-msg" title={armedClose.message}>{armedClose.message}</span>
          <div className="tab-close-confirm-actions">
            <button
              type="button"
              className="tab-close-confirm-btn is-confirm"
              onClick={() => onConfirmArmedClose?.()}
            >
              {t('tab.confirm')}
            </button>
            <button
              type="button"
              className="tab-close-confirm-btn is-cancel"
              onClick={() => onCancelArmedClose?.()}
            >
              {t('tab.cancel')}
            </button>
          </div>
        </div>
      )}
    </header>
  );
};

export const TabBar = React.memo(TabBarInner);
TabBar.displayName = 'TabBar';
