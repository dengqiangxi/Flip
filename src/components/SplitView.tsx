import React, { useEffect, useMemo, useRef, useState } from 'react';
import type {
  AppSettings,
  BroadcastTabState,
  CommandBlock,
  ConnectionLogEntry,
  EnvTag,
  FaultHandoffBundle,
  HostProtectionMode,
  HostRecord,
  PasteConfirmation,
  SessionInfo,
  SplitDropPlacement,
  SplitNode,
  ThemeDefinition,
  TmuxAttachConfig,
  TmuxWorkspaceRestoreRef,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { collectPanes } from '../state/workspace';
import { inferHostEnv } from './Sidebar';
import { TerminalHostSlot, useTerminalHostPool } from './TerminalHostPool';
import { TerminalPane, type TerminalPaneHandle } from './TerminalPane';

const EMPTY_CONNECTION_LOGS: ConnectionLogEntry[] = [];
const EMPTY_COMMAND_BLOCKS: CommandBlock[] = [];

interface SplitViewProps {
  node: SplitNode;
  activePaneId: string;
  zoomedPaneId?: string | null;
  isSplitRoot?: boolean;
  isTabActive: boolean;
  searchOpen: boolean;
  envTag?: EnvTag | null;
  hosts?: HostRecord[];
  mcpClientName?: string | null;
  broadcastState?: BroadcastTabState;
  isDragOver?: boolean;
  draggingTabId?: string | null;
  onDropTabToSplit?: (sourceTabId: string, targetPaneId: string, placement: SplitDropPlacement) => void;
  sessions?: Record<string, SessionInfo>;
  connectionLogs?: Record<string, ConnectionLogEntry[]>;
  commandBlocks?: Record<string, CommandBlock[]>;
  settings: AppSettings;
  theme: ThemeDefinition;
  t: (key: I18nKey) => string;
  onFocusPane: (paneId: string) => void;
  onToggleZoomPane?: (paneId: string) => void;
  onToggleBroadcastPane?: (paneId: string) => void;
  onBroadcastInput?: (sourcePaneId: string, data: string | Uint8Array) => void;
  onResizeSplit: (splitId: string, ratio: number) => void;
  onCloseSearch: () => void;
  onRequestPasteConfirm: (req: PasteConfirmation) => void;
  onReopenPane: (paneId: string) => void;
  onReconnectSsh: (sessionId: string) => void;
  onClosePane: (paneId: string) => void;
  onOpenSftp?: (hostId: string, sessionId: string, cwd?: string | null) => void;
  onConfirmPendingTmuxRestore?: (paneId: string, ref: TmuxWorkspaceRestoreRef) => void;
  onOpenTmuxAttach?: (
    hostId: string,
    attach: TmuxAttachConfig,
    opts?: { privateMode?: boolean; controlMode?: boolean; sourceSessionId?: string | null },
  ) => void;
  onFocusExistingSession?: (sessionId: string) => void;
  onToggleRecording?: (sessionId: string) => void;
  onTogglePrivateMode?: (sessionId: string) => void;
  onSplitRight?: () => void;
  onSplitDown?: () => void;
  onParkPane?: (paneId: string) => void;
  onFloatPipPane?: (paneId: string) => void;
  onOpenSearch?: () => void;
  onBell?: (sessionId: string) => void;
  onBackgroundOutput?: (sessionId: string) => void;
  onNotify?: (text: string, tone?: 'ok' | 'info' | 'warn' | 'danger') => void;
  onExplainError?: (structuredContext: string) => void;
  onFaultHandoff?: (bundle: FaultHandoffBundle) => void;
  onSnippetSaved?: () => void;
  onRegisterHandle?: (sessionId: string, handle: TerminalPaneHandle | null) => void;
  onFirstOutput?: (sessionId: string) => void;
}

function subtreeContainsPane(node: SplitNode, paneId: string): boolean {
  if (node.kind === 'pane') return node.id === paneId;
  return subtreeContainsPane(node.first, paneId) || subtreeContainsPane(node.second, paneId);
}

const SplitViewInner: React.FC<SplitViewProps> = ({
  node,
  activePaneId,
  zoomedPaneId = null,
  isSplitRoot,
  isTabActive,
  searchOpen,
  envTag,
  hosts,
  mcpClientName,
  broadcastState,
  isDragOver = false,
  draggingTabId = null,
  onDropTabToSplit,
  sessions,
  connectionLogs,
  commandBlocks,
  settings,
  theme,
  t,
  onFocusPane,
  onToggleZoomPane,
  onToggleBroadcastPane,
  onBroadcastInput,
  onResizeSplit,
  onCloseSearch,
  onRequestPasteConfirm,
  onReopenPane,
  onReconnectSsh,
  onClosePane,
  onOpenSftp,
  onConfirmPendingTmuxRestore,
  onOpenTmuxAttach,
  onFocusExistingSession,
  onToggleRecording,
  onTogglePrivateMode,
  onSplitRight,
  onSplitDown,
  onParkPane,
  onFloatPipPane,
  onOpenSearch,
  onBell,
  onBackgroundOutput,
  onNotify,
  onExplainError,
  onFaultHandoff,
  onSnippetSaved,
  onRegisterHandle,
  onFirstOutput,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const hostPool = useTerminalHostPool();
  const [draggingRatio, setDraggingRatio] = useState<number | null>(null);
  const rafIdRef = useRef<number | null>(null);
  const pendingRatioRef = useRef<number | null>(null);
  const activeDragCleanupRef = useRef<(() => void) | null>(null);
  const onResizeSplitRef = useRef(onResizeSplit);
  onResizeSplitRef.current = onResizeSplit;

  useEffect(() => {
    return () => {
      activeDragCleanupRef.current?.();
      if (rafIdRef.current !== null && typeof cancelAnimationFrame === 'function') {
        cancelAnimationFrame(rafIdRef.current);
        rafIdRef.current = null;
      }
      pendingRatioRef.current = null;
    };
  }, []);

  const handleToggleZoom = useMemo(
    () => (onToggleZoomPane ? () => onToggleZoomPane(node.id) : undefined),
    [onToggleZoomPane, node.id],
  );
  const handleToggleBroadcastPane = useMemo(
    () => (onToggleBroadcastPane ? () => onToggleBroadcastPane(node.id) : undefined),
    [onToggleBroadcastPane, node.id],
  );
  const handleBroadcastInput = useMemo(
    () =>
      onBroadcastInput
        ? (data: string | Uint8Array) => onBroadcastInput(node.id, data)
        : undefined,
    [onBroadcastInput, node.id],
  );
  const handleParkPane = useMemo(
    () => (onParkPane ? () => onParkPane(node.id) : undefined),
    [onParkPane, node.id],
  );
  const handleFloatPipPane = useMemo(
    () => (onFloatPipPane ? () => onFloatPipPane(node.id) : undefined),
    [onFloatPipPane, node.id],
  );

  const splitActive = isSplitRoot ?? collectPanes(node).length > 1;

  if (node.kind === 'pane') {
    if (node.pendingRemoteRestore) {
      const pending = node.pendingRemoteRestore;
      const label = hosts?.find(h => h.id === pending.hostId)?.label || pending.quickConnect || node.title;
      return (
        <section className="remote-restore-pane" onClick={() => onFocusPane(node.id)}>
          <strong>{label}</strong>
          <span>{t(pending.waitForUnlock ? 'workspace.waitingUnlock' : 'workspace.restoreRemoteFailed')}</span>
          <div className="row-actions">
            <button type="button" className="btn-secondary" onClick={() => onReopenPane(node.id)}>{t('media.retry')}</button>
            <button type="button" className="btn-ghost" onClick={() => onClosePane(node.id)}>{t('tab.close')}</button>
          </div>
        </section>
      );
    }
    if (hostPool) {
      return (
        <TerminalHostSlot
          sessionId={node.sessionId}
          isVisible={isTabActive}
          isFocused={activePaneId === node.id}
        />
      );
    }
    const bcMode = broadcastState?.mode ?? 'off';
    const isBroadcastTarget =
      bcMode === 'all' ||
      (bcMode === 'selected' && Boolean(broadcastState?.selectedPaneIds.includes(node.id)));
    const paneSess = sessions?.[node.sessionId];
    const paneHost =
      paneSess?.hostId && hosts ? hosts.find((h) => h.id === paneSess.hostId) : undefined;
    const paneEnvTag: EnvTag | null = paneHost
      ? inferHostEnv(paneHost)
      : paneSess?.kind === 'local'
        ? 'local'
        : (envTag ?? null);
    const paneProtectionMode: HostProtectionMode = paneHost?.effectiveProtectionMode ?? 'standard';
    return (
      <TerminalPane
        paneId={node.id}
        sessionId={node.sessionId}
        sessionInfo={paneSess}
        connectionLogs={connectionLogs?.[node.sessionId] ?? EMPTY_CONNECTION_LOGS}
        commandBlocks={commandBlocks?.[node.sessionId] ?? EMPTY_COMMAND_BLOCKS}
        isTabActive={isTabActive}
        isPaneFocused={activePaneId === node.id}
        isSplitPane={splitActive}
        isZoomed={zoomedPaneId === node.id}
        broadcastMode={bcMode}
        isBroadcastTarget={isBroadcastTarget}
        isDragOver={isDragOver && activePaneId === node.id}
        draggingTabId={draggingTabId}
        onDropTabToSplit={onDropTabToSplit}
        envTag={paneEnvTag}
        protectionMode={paneProtectionMode}
        mcpClientName={mcpClientName}
        searchOpen={searchOpen}
        settings={settings}
        theme={theme}
        t={t}
        onFocusPane={onFocusPane}
        onToggleZoom={handleToggleZoom}
        onToggleBroadcastPane={handleToggleBroadcastPane}
        onBroadcastInput={handleBroadcastInput}
        onCloseSearch={onCloseSearch}
        onRequestPasteConfirm={onRequestPasteConfirm}
        onReopenPane={onReopenPane}
        onReconnectSsh={onReconnectSsh}
        onClosePane={onClosePane}
        onOpenSftp={onOpenSftp}
        pendingTmuxRestore={node.pendingTmuxRestore ?? null}
        onConfirmPendingTmuxRestore={onConfirmPendingTmuxRestore}
        onOpenTmuxAttach={onOpenTmuxAttach}
        onFocusExistingSession={onFocusExistingSession}
        onToggleRecording={onToggleRecording}
        onTogglePrivateMode={onTogglePrivateMode}
        onSplitRight={onSplitRight}
        onSplitDown={onSplitDown}
        onParkPane={handleParkPane}
        onFloatPipPane={handleFloatPipPane}
        onOpenSearch={onOpenSearch}
        onBell={onBell}
        onBackgroundOutput={onBackgroundOutput}
        onNotify={onNotify}
        onExplainError={onExplainError}
        onFaultHandoff={onFaultHandoff}
        onSnippetSaved={onSnippetSaved}
        onRegisterHandle={onRegisterHandle}
        onFirstOutput={onFirstOutput}
      />
    );
  }

  const isHorizontal = node.direction === 'horizontal';
  const zoomInFirst = zoomedPaneId ? subtreeContainsPane(node.first, zoomedPaneId) : false;
  const zoomInSecond = zoomedPaneId ? subtreeContainsPane(node.second, zoomedPaneId) : false;
  const hideFirst = Boolean(zoomedPaneId && !zoomInFirst && zoomInSecond);
  const hideSecond = Boolean(zoomedPaneId && !zoomInSecond && zoomInFirst);

  const handlePointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    if (activeDragCleanupRef.current || e.button !== 0) return;
    const pointerId = e.pointerId;
    const container = containerRef.current;
    if (!container) return;
    const rect = container.getBoundingClientRect();
    const axisSize = isHorizontal ? rect.width : rect.height;
    if (axisSize <= 0) return;

    const target = e.currentTarget;
    if (typeof target.setPointerCapture === 'function') {
      try {
        target.setPointerCapture(e.pointerId);
      } catch {
        // Ignore capture failures in synthetic/test pointer events
      }
    }


    pendingRatioRef.current = null;
    const resizeBodyClass = isHorizontal ? 'is-split-resizing-h' : 'is-split-resizing-v';
    document.body.classList.add(resizeBodyClass);

    const onMove = (ev: PointerEvent) => {
      if (ev.pointerId !== pointerId) return;
      const ratio = isHorizontal
        ? (ev.clientX - rect.left) / rect.width
        : (ev.clientY - rect.top) / rect.height;
      const clamped = Math.min(0.85, Math.max(0.15, ratio));
      pendingRatioRef.current = clamped;
      if (rafIdRef.current === null) {
        if (typeof requestAnimationFrame === 'function') {
          rafIdRef.current = requestAnimationFrame(() => {
            rafIdRef.current = null;
            if (pendingRatioRef.current !== null) {
              setDraggingRatio(pendingRatioRef.current);
            }
          });
        } else {
          setDraggingRatio(clamped);
        }
      }
    };

    const removeListeners = () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onEnd);
      window.removeEventListener('pointercancel', onEnd);
      target.removeEventListener('lostpointercapture', onEnd);
      document.body.classList.remove(resizeBodyClass);
      activeDragCleanupRef.current = null;
    };

    const onEnd = (ev: PointerEvent) => {
      if (ev.pointerId !== pointerId) return;
      if (rafIdRef.current !== null && typeof cancelAnimationFrame === 'function') {
        cancelAnimationFrame(rafIdRef.current);
        rafIdRef.current = null;
      }
      const finalRatio = pendingRatioRef.current;
      pendingRatioRef.current = null;
      setDraggingRatio(null);
      removeListeners();
      if (finalRatio !== null) {
        onResizeSplitRef.current(node.id, finalRatio);
      }
    };

    activeDragCleanupRef.current = () => {
      if (rafIdRef.current !== null && typeof cancelAnimationFrame === 'function') {
        cancelAnimationFrame(rafIdRef.current);
        rafIdRef.current = null;
      }
      pendingRatioRef.current = null;
      removeListeners();
    };

    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onEnd);
    window.addEventListener('pointercancel', onEnd);
    target.addEventListener('lostpointercapture', onEnd);
  };

  const effectiveRatio = draggingRatio ?? node.ratio;

  return (
    <div
      ref={containerRef}
      className={`split-container ${isHorizontal ? 'split-horizontal' : 'split-vertical'}`}
    >
      <div
        className="split-child"
        style={{
          flex: hideSecond ? 1 : effectiveRatio,
          display: hideFirst ? 'none' : 'flex',
        }}
      >
        <SplitView
          node={node.first}
          activePaneId={activePaneId}
          zoomedPaneId={zoomedPaneId}
          isSplitRoot={splitActive}
          isTabActive={isTabActive && !hideFirst}
          searchOpen={searchOpen}
          envTag={envTag}
          hosts={hosts}
          mcpClientName={mcpClientName}
          broadcastState={broadcastState}
          isDragOver={isDragOver}
          draggingTabId={draggingTabId}
          onDropTabToSplit={onDropTabToSplit}
          sessions={sessions}
          connectionLogs={connectionLogs}
          commandBlocks={commandBlocks}
          settings={settings}
          theme={theme}
          t={t}
          onFocusPane={onFocusPane}
          onToggleZoomPane={onToggleZoomPane}
          onToggleBroadcastPane={onToggleBroadcastPane}
          onBroadcastInput={onBroadcastInput}
          onResizeSplit={onResizeSplit}
          onCloseSearch={onCloseSearch}
          onRequestPasteConfirm={onRequestPasteConfirm}
          onReopenPane={onReopenPane}
          onReconnectSsh={onReconnectSsh}
          onClosePane={onClosePane}
          onOpenSftp={onOpenSftp}
          onConfirmPendingTmuxRestore={onConfirmPendingTmuxRestore}
          onOpenTmuxAttach={onOpenTmuxAttach}
          onFocusExistingSession={onFocusExistingSession}
          onToggleRecording={onToggleRecording}
          onTogglePrivateMode={onTogglePrivateMode}
          onSplitRight={onSplitRight}
          onSplitDown={onSplitDown}
          onParkPane={onParkPane}
          onFloatPipPane={onFloatPipPane}
          onOpenSearch={onOpenSearch}
          onBell={onBell}
          onBackgroundOutput={onBackgroundOutput}
          onNotify={onNotify}
          onExplainError={onExplainError}
          onFaultHandoff={onFaultHandoff}
          onSnippetSaved={onSnippetSaved}
          onRegisterHandle={onRegisterHandle}
          onFirstOutput={onFirstOutput}
        />
      </div>
      {!hideFirst && !hideSecond && (
        <div
          role="separator"
          aria-orientation={isHorizontal ? 'vertical' : 'horizontal'}
          aria-valuemin={15}
          aria-valuemax={85}
          aria-valuenow={Math.round((draggingRatio ?? node.ratio) * 100)}
          aria-label={isHorizontal ? 'Resize horizontal split' : 'Resize vertical split'}
          tabIndex={0}
          className={`split-divider ${isHorizontal ? 'divider-horizontal' : 'divider-vertical'} ${draggingRatio !== null ? 'is-dragging' : ''}`}
          onPointerDown={handlePointerDown}
          onDoubleClick={() => onResizeSplit(node.id, 0.5)}
          onKeyDown={(e) => {
            const step = e.shiftKey ? 0.01 : 0.05;
            if (isHorizontal && (e.key === 'ArrowLeft' || e.key === 'ArrowRight')) {
              e.preventDefault();
              const delta = e.key === 'ArrowLeft' ? -step : step;
              const next = Math.min(0.85, Math.max(0.15, Math.round((node.ratio + delta) * 100) / 100));
              onResizeSplit(node.id, next);
            } else if (!isHorizontal && (e.key === 'ArrowUp' || e.key === 'ArrowDown')) {
              e.preventDefault();
              const delta = e.key === 'ArrowUp' ? -step : step;
              const next = Math.min(0.85, Math.max(0.15, Math.round((node.ratio + delta) * 100) / 100));
              onResizeSplit(node.id, next);
            } else if (e.key === 'Home' || e.key === 'Enter') {
              e.preventDefault();
              onResizeSplit(node.id, 0.5);
            }
          }}
        >
          {draggingRatio !== null && (
            <span className="split-ratio-hud tabular-nums">
              {Math.round(draggingRatio * 100)}% · {Math.round((1 - draggingRatio) * 100)}%
            </span>
          )}
        </div>
      )}
      <div
        className="split-child"
        style={{
          flex: hideFirst ? 1 : 1 - effectiveRatio,
          display: hideSecond ? 'none' : 'flex',
        }}
      >
        <SplitView
          node={node.second}
          activePaneId={activePaneId}
          zoomedPaneId={zoomedPaneId}
          isSplitRoot={splitActive}
          isTabActive={isTabActive && !hideSecond}
          searchOpen={searchOpen}
          envTag={envTag}
          hosts={hosts}
          mcpClientName={mcpClientName}
          broadcastState={broadcastState}
          isDragOver={isDragOver}
          draggingTabId={draggingTabId}
          onDropTabToSplit={onDropTabToSplit}
          sessions={sessions}
          connectionLogs={connectionLogs}
          commandBlocks={commandBlocks}
          settings={settings}
          theme={theme}
          t={t}
          onFocusPane={onFocusPane}
          onToggleZoomPane={onToggleZoomPane}
          onToggleBroadcastPane={onToggleBroadcastPane}
          onBroadcastInput={onBroadcastInput}
          onResizeSplit={onResizeSplit}
          onCloseSearch={onCloseSearch}
          onRequestPasteConfirm={onRequestPasteConfirm}
          onReopenPane={onReopenPane}
          onReconnectSsh={onReconnectSsh}
          onClosePane={onClosePane}
          onOpenSftp={onOpenSftp}
          onConfirmPendingTmuxRestore={onConfirmPendingTmuxRestore}
          onOpenTmuxAttach={onOpenTmuxAttach}
          onFocusExistingSession={onFocusExistingSession}
          onToggleRecording={onToggleRecording}
          onTogglePrivateMode={onTogglePrivateMode}
          onSplitRight={onSplitRight}
          onSplitDown={onSplitDown}
          onParkPane={onParkPane}
          onFloatPipPane={onFloatPipPane}
          onOpenSearch={onOpenSearch}
          onBell={onBell}
          onBackgroundOutput={onBackgroundOutput}
          onNotify={onNotify}
          onExplainError={onExplainError}
          onFaultHandoff={onFaultHandoff}
          onSnippetSaved={onSnippetSaved}
          onRegisterHandle={onRegisterHandle}
          onFirstOutput={onFirstOutput}
        />
      </div>
    </div>
  );
};

export const SplitView = React.memo(SplitViewInner);
SplitView.displayName = 'SplitView';
