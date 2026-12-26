import React, { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef } from 'react';
import { createPortal } from 'react-dom';
import type {
  AppSettings,
  EnvTag,
  FaultHandoffBundle,
  HostProtectionMode,
  PasteConfirmation,
  SplitDropPlacement,
  ThemeDefinition,
  TmuxAttachConfig,
  TmuxWorkspaceRestoreRef,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { TerminalPane, type TerminalPaneHandle } from './TerminalPane';

export interface PooledTerminalDescriptor {
  sessionId: string;
  paneId: string;
  tabId: string | null;
  isTabActive: boolean;
  isPaneFocused: boolean;
  isSplitPane: boolean;
  isZoomed: boolean;
  isPip: boolean;
  broadcastMode: 'off' | 'all' | 'selected';
  isBroadcastTarget: boolean;
  isDragOver: boolean;
  draggingTabId: string | null;
  tabDropPreviewPlacement: SplitDropPlacement | null;
  envTag: EnvTag | null;
  protectionMode: HostProtectionMode;
  mcpClientName: string | null;
  searchOpen: boolean;
  pendingTmuxRestore: TmuxWorkspaceRestoreRef | null;
}

export interface PooledTerminalSharedCallbacks {
  settings: AppSettings;
  theme: ThemeDefinition;
  t: (key: I18nKey) => string;
  onDropTabToSplit: (
    targetTabId: string,
    sourceTabId: string,
    targetPaneId: string,
    placement: SplitDropPlacement,
  ) => void;
  onDetachPaneToTab: (tabId: string, paneId: string) => void;
  onMovePaneInSplit: (
    tabId: string,
    sourcePaneId: string,
    targetPaneId: string,
    placement: SplitDropPlacement,
  ) => void;
  onPaneDragHover: (
    hover: { targetTabId: string; targetPaneId: string; placement: SplitDropPlacement } | null,
  ) => void;
  onFocusPane: (tabId: string, paneId: string) => void;
  onToggleZoomPane: (tabId: string, paneId: string) => void;
  onToggleBroadcastPane: (tabId: string, paneId: string) => void;
  onBroadcastInput: (tabId: string, sourcePaneId: string, data: string | Uint8Array) => void;
  onCloseSearch: () => void;
  onRequestPasteConfirm: (req: PasteConfirmation) => void;
  onReopenPane: (paneId: string) => void;
  onReconnectSsh: (sessionId: string) => void;
  onClosePane: (paneId: string) => void;
  onClosePipSession: (sessionId: string) => void;
  onOpenSftp: (hostId: string, sessionId: string, cwd?: string | null) => void;
  onConfirmPendingTmuxRestore: (paneId: string, ref: TmuxWorkspaceRestoreRef) => void;
  onOpenTmuxAttach: (
    hostId: string,
    attach: TmuxAttachConfig,
    opts?: { privateMode?: boolean },
  ) => void;
  onFocusExistingSession: (sessionId: string) => void;
  onToggleRecording: (sessionId: string) => void;
  onTogglePrivateMode: (sessionId: string) => void;
  onSplitRight: (tabId: string) => void;
  onSplitDown: (tabId: string) => void;
  onParkPane: (paneId: string, tabId: string) => void;
  onFloatPipPane: (tabId: string, paneId: string) => void;
  onOpenSearch: () => void;
  onBell: (sessionId: string) => void;
  onBackgroundOutput: (sessionId: string) => void;
  onNotify: (text: string, tone?: 'ok' | 'info' | 'warn' | 'danger') => void;
  onExplainError: (structuredContext: string) => void;
  onFaultHandoff: (bundle: FaultHandoffBundle) => void;
  onSnippetSaved: () => void;
  onRegisterHandle: (sessionId: string, handle: TerminalPaneHandle | null) => void;
  onFirstOutput: (sessionId: string) => void;
}

export interface TerminalHostPoolApi {
  claimHost: (sessionId: string, slotEl: HTMLElement) => HTMLDivElement;
  releaseHost: (sessionId: string, slotEl: HTMLElement) => void;
  scheduleFitAfterReparent: (sessionId: string, restoreFocus: boolean) => void;
}

const TerminalHostPoolContext = createContext<TerminalHostPoolApi | null>(null);

export function useTerminalHostPool(): TerminalHostPoolApi | null {
  return useContext(TerminalHostPoolContext);
}

function descriptorsEqual(a: PooledTerminalDescriptor, b: PooledTerminalDescriptor): boolean {
  return (
    a.sessionId === b.sessionId &&
    a.paneId === b.paneId &&
    a.tabId === b.tabId &&
    a.isTabActive === b.isTabActive &&
    a.isPaneFocused === b.isPaneFocused &&
    a.isSplitPane === b.isSplitPane &&
    a.isZoomed === b.isZoomed &&
    a.isPip === b.isPip &&
    a.broadcastMode === b.broadcastMode &&
    a.isBroadcastTarget === b.isBroadcastTarget &&
    a.isDragOver === b.isDragOver &&
    a.draggingTabId === b.draggingTabId &&
    a.tabDropPreviewPlacement === b.tabDropPreviewPlacement &&
    a.envTag === b.envTag &&
    a.protectionMode === b.protectionMode &&
    a.mcpClientName === b.mcpClientName &&
    a.searchOpen === b.searchOpen &&
    a.pendingTmuxRestore === b.pendingTmuxRestore
  );
}

const NOOP = () => {};

interface PooledTerminalPortalProps {
  hostEl: HTMLDivElement;
  descriptor: PooledTerminalDescriptor;
  shared: PooledTerminalSharedCallbacks;
}

const PooledTerminalPortal = React.memo<PooledTerminalPortalProps>(
  ({ hostEl, descriptor, shared }) => {
    const sharedRef = useRef(shared);
    sharedRef.current = shared;
    const descRef = useRef(descriptor);
    descRef.current = descriptor;

    const handleDropTabToSplit = useCallback(
      (sourceTabId: string, targetPaneId: string, placement: SplitDropPlacement) => {
        const tid = descRef.current.tabId;
        if (tid) sharedRef.current.onDropTabToSplit(tid, sourceTabId, targetPaneId, placement);
      },
      [],
    );
    const handleDetachPaneToTab = useCallback(() => {
      const { tabId, paneId } = descRef.current;
      if (tabId) sharedRef.current.onDetachPaneToTab(tabId, paneId);
    }, []);
    const handleMovePaneInSplit = useCallback(
      (sourcePaneId: string, targetPaneId: string, placement: SplitDropPlacement) => {
        const tid = descRef.current.tabId;
        if (tid) sharedRef.current.onMovePaneInSplit(tid, sourcePaneId, targetPaneId, placement);
      },
      [],
    );
    const handlePaneDragHover = useCallback(
      (
        hover: { targetTabId: string; targetPaneId: string; placement: SplitDropPlacement } | null,
      ) => {
        sharedRef.current.onPaneDragHover(hover);
      },
      [],
    );
    const handleFocusPane = useCallback((paneId: string) => {
      const tid = descRef.current.tabId;
      if (tid) sharedRef.current.onFocusPane(tid, paneId);
    }, []);
    const handleToggleZoom = useCallback(() => {
      const { tabId, paneId } = descRef.current;
      if (tabId) sharedRef.current.onToggleZoomPane(tabId, paneId);
    }, []);
    const handleToggleBroadcastPane = useCallback(() => {
      const { tabId, paneId } = descRef.current;
      if (tabId) sharedRef.current.onToggleBroadcastPane(tabId, paneId);
    }, []);
    const handleBroadcastInput = useCallback((data: string | Uint8Array) => {
      const { tabId, paneId } = descRef.current;
      if (tabId) sharedRef.current.onBroadcastInput(tabId, paneId, data);
    }, []);
    const handleSplitRight = useCallback(() => {
      const tid = descRef.current.tabId;
      if (tid) sharedRef.current.onSplitRight(tid);
    }, []);
    const handleSplitDown = useCallback(() => {
      const tid = descRef.current.tabId;
      if (tid) sharedRef.current.onSplitDown(tid);
    }, []);
    const handleParkPane = useCallback(() => {
      const { tabId, paneId } = descRef.current;
      if (tabId) sharedRef.current.onParkPane(paneId, tabId);
    }, []);
    const handleFloatPipPane = useCallback(() => {
      const { tabId, paneId } = descRef.current;
      if (tabId) sharedRef.current.onFloatPipPane(tabId, paneId);
    }, []);
    const handleClosePane = useCallback((paneId: string) => {
      if (descRef.current.isPip) {
        sharedRef.current.onClosePipSession(descRef.current.sessionId);
      } else {
        sharedRef.current.onClosePane(paneId);
      }
    }, []);

    const isInTab = descriptor.tabId !== null && !descriptor.isPip;

    return createPortal(
      <TerminalPane
        paneId={descriptor.paneId}
        tabId={descriptor.tabId}
        sessionId={descriptor.sessionId}
        isTabActive={descriptor.isTabActive}
        isPaneFocused={descriptor.isPaneFocused}
        isSplitPane={descriptor.isSplitPane}
        isZoomed={descriptor.isZoomed}
        isPip={descriptor.isPip}
        broadcastMode={descriptor.broadcastMode}
        isBroadcastTarget={descriptor.isBroadcastTarget}
        isDragOver={descriptor.isDragOver}
        draggingTabId={descriptor.draggingTabId}
        tabDropPreviewPlacement={descriptor.tabDropPreviewPlacement}
        onDropTabToSplit={isInTab ? handleDropTabToSplit : undefined}
        onDetachPaneToTab={isInTab ? handleDetachPaneToTab : undefined}
        onMovePaneInSplit={isInTab ? handleMovePaneInSplit : undefined}
        onPaneDragHover={isInTab ? handlePaneDragHover : undefined}
        envTag={descriptor.envTag}
        protectionMode={descriptor.protectionMode}
        mcpClientName={descriptor.mcpClientName}
        searchOpen={descriptor.searchOpen}
        settings={shared.settings}
        theme={shared.theme}
        t={shared.t}
        onFocusPane={isInTab ? handleFocusPane : NOOP}
        onToggleZoom={isInTab ? handleToggleZoom : undefined}
        onToggleBroadcastPane={isInTab ? handleToggleBroadcastPane : undefined}
        onBroadcastInput={isInTab ? handleBroadcastInput : undefined}
        onCloseSearch={shared.onCloseSearch}
        onRequestPasteConfirm={shared.onRequestPasteConfirm}
        onReopenPane={isInTab ? shared.onReopenPane : NOOP}
        onReconnectSsh={shared.onReconnectSsh}
        onClosePane={handleClosePane}
        onOpenSftp={shared.onOpenSftp}
        pendingTmuxRestore={descriptor.pendingTmuxRestore}
        onConfirmPendingTmuxRestore={shared.onConfirmPendingTmuxRestore}
        onOpenTmuxAttach={shared.onOpenTmuxAttach}
        onFocusExistingSession={shared.onFocusExistingSession}
        onToggleRecording={shared.onToggleRecording}
        onTogglePrivateMode={shared.onTogglePrivateMode}
        onSplitRight={isInTab ? handleSplitRight : undefined}
        onSplitDown={isInTab ? handleSplitDown : undefined}
        onParkPane={isInTab ? handleParkPane : undefined}
        onFloatPipPane={isInTab ? handleFloatPipPane : undefined}
        onOpenSearch={isInTab ? shared.onOpenSearch : undefined}
        onBell={shared.onBell}
        onBackgroundOutput={shared.onBackgroundOutput}
        onNotify={shared.onNotify}
        onExplainError={shared.onExplainError}
        onFaultHandoff={shared.onFaultHandoff}
        onSnippetSaved={shared.onSnippetSaved}
        onRegisterHandle={shared.onRegisterHandle}
        onFirstOutput={shared.onFirstOutput}
      />,
      hostEl,
    );
  },
  (prev, next) =>
    prev.hostEl === next.hostEl &&
    prev.shared === next.shared &&
    descriptorsEqual(prev.descriptor, next.descriptor),
);
PooledTerminalPortal.displayName = 'PooledTerminalPortal';

interface TerminalHostPoolProviderProps {
  descriptors: PooledTerminalDescriptor[];
  shared: PooledTerminalSharedCallbacks;
  onAfterReparent: (sessionId: string, restoreFocus: boolean) => void;
  children: React.ReactNode;
}

/**
 * Maintains one persistent DOM host element (`hostEl`) per live `sessionId` and mounts all
 * `TerminalPane` instances flat via `createPortal` keyed solely by `sessionId`.
 *
 * Layout containers (`SplitView`, `PipTerminalOverlay`) render lightweight `<TerminalHostSlot>`
 * placeholders that reparent `hostEl` via `appendChild`, guaranteeing zero xterm teardown
 * across split/merge/sibling-close/park/PiP transitions.
 */
export const TerminalHostPoolProvider: React.FC<TerminalHostPoolProviderProps> = ({
  descriptors,
  shared,
  onAfterReparent,
  children,
}) => {
  const hostsRef = useRef<Map<string, HTMLDivElement>>(new Map());
  const parkingRootRef = useRef<HTMLDivElement | null>(null);
  const pendingRafRef = useRef<Map<string, number>>(new Map());
  const onAfterReparentRef = useRef(onAfterReparent);
  onAfterReparentRef.current = onAfterReparent;

  const getOrCreateHostEl = useCallback((sessionId: string): HTMLDivElement => {
    let el = hostsRef.current.get(sessionId);
    if (!el) {
      el = document.createElement('div');
      el.className = 'terminal-host-el';
      el.dataset.sessionId = sessionId;
      el.style.width = '100%';
      el.style.height = '100%';
      el.style.display = 'flex';
      el.style.flexDirection = 'column';
      el.style.minHeight = '0';
      el.style.minWidth = '0';
      el.style.flex = '1';
      hostsRef.current.set(sessionId, el);
      if (parkingRootRef.current) {
        parkingRootRef.current.appendChild(el);
      }
    }
    return el;
  }, []);

  const claimHost = useCallback(
    (sessionId: string, slotEl: HTMLElement): HTMLDivElement => {
      const hostEl = getOrCreateHostEl(sessionId);
      if (hostEl.parentElement !== slotEl) {
        slotEl.appendChild(hostEl);
      }
      return hostEl;
    },
    [getOrCreateHostEl],
  );

  const releaseHost = useCallback((sessionId: string, slotEl: HTMLElement) => {
    const hostEl = hostsRef.current.get(sessionId);
    if (!hostEl) return;
    // Only park if no other slot already claimed this hostEl during the same commit.
    if (hostEl.parentElement === slotEl) {
      if (parkingRootRef.current) {
        parkingRootRef.current.appendChild(hostEl);
      } else {
        slotEl.removeChild(hostEl);
      }
    }
  }, []);

  const scheduleFitAfterReparent = useCallback((sessionId: string, restoreFocus: boolean) => {
    const prevRaf = pendingRafRef.current.get(sessionId);
    if (prevRaf !== undefined && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(prevRaf);
    }
    if (typeof requestAnimationFrame === 'function') {
      const raf = requestAnimationFrame(() => {
        pendingRafRef.current.delete(sessionId);
        onAfterReparentRef.current(sessionId, restoreFocus);
      });
      pendingRafRef.current.set(sessionId, raf);
    } else {
      onAfterReparentRef.current(sessionId, restoreFocus);
    }
  }, []);

  // Prune host elements for closed sessions so DOM nodes never leak.
  useEffect(() => {
    const liveIds = new Set(descriptors.map((d) => d.sessionId));
    for (const [sid, hostEl] of Array.from(hostsRef.current.entries())) {
      if (!liveIds.has(sid)) {
        const raf = pendingRafRef.current.get(sid);
        if (raf !== undefined && typeof cancelAnimationFrame === 'function') {
          cancelAnimationFrame(raf);
        }
        pendingRafRef.current.delete(sid);
        hostEl.remove();
        hostsRef.current.delete(sid);
      }
    }
  }, [descriptors]);

  useEffect(() => {
    const hosts = hostsRef.current;
    const rafs = pendingRafRef.current;
    return () => {
      for (const raf of rafs.values()) {
        if (typeof cancelAnimationFrame === 'function') cancelAnimationFrame(raf);
      }
      rafs.clear();
      for (const el of hosts.values()) {
        el.remove();
      }
      hosts.clear();
    };
  }, []);

  const api = useMemo<TerminalHostPoolApi>(
    () => ({ claimHost, releaseHost, scheduleFitAfterReparent }),
    [claimHost, releaseHost, scheduleFitAfterReparent],
  );

  return (
    <TerminalHostPoolContext.Provider value={api}>
      {children}
      <div
        ref={parkingRootRef}
        className="terminal-host-parking"
        style={{ display: 'none' }}
        aria-hidden="true"
      />
      {descriptors.map((desc) => (
        <PooledTerminalPortal
          key={desc.sessionId}
          hostEl={getOrCreateHostEl(desc.sessionId)}
          descriptor={desc}
          shared={shared}
        />
      ))}
    </TerminalHostPoolContext.Provider>
  );
};

interface TerminalHostSlotProps {
  sessionId: string;
  isVisible: boolean;
  isFocused: boolean;
  className?: string;
}

/**
 * Lightweight layout placeholder that claims a pooled terminal's persistent `hostEl`
 * via `appendChild` and triggers a post-reparent rAF `fit() + refresh()`.
 */
export const TerminalHostSlot = React.memo<TerminalHostSlotProps>(
  ({ sessionId, isVisible, isFocused, className }) => {
    const pool = useTerminalHostPool();
    const slotRef = useRef<HTMLDivElement | null>(null);
    const isVisibleRef = useRef(isVisible);
    const isFocusedRef = useRef(isFocused);
    isVisibleRef.current = isVisible;
    isFocusedRef.current = isFocused;

    useLayoutEffect(() => {
      const slotEl = slotRef.current;
      if (!pool || !slotEl) return;
      pool.claimHost(sessionId, slotEl);
      if (isVisibleRef.current) {
        pool.scheduleFitAfterReparent(sessionId, isFocusedRef.current);
      }
      return () => {
        pool.releaseHost(sessionId, slotEl);
      };
    }, [pool, sessionId]);

    return (
      <div
        ref={slotRef}
        className={className ? `terminal-host-slot ${className}` : 'terminal-host-slot'}
        data-session-id={sessionId}
        style={{
          width: '100%',
          height: '100%',
          display: 'flex',
          flexDirection: 'column',
          minHeight: 0,
          minWidth: 0,
          flex: 1,
        }}
      />
    );
  },
);
TerminalHostSlot.displayName = 'TerminalHostSlot';
