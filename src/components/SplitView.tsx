import React, { useRef } from 'react';
import type {
  AppSettings,
  BroadcastTabState,
  CommandBlock,
  ConnectionLogEntry,
  EnvTag,
  PasteConfirmation,
  SessionInfo,
  SplitNode,
  ThemeDefinition,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { collectPanes } from '../state/workspace';
import { TerminalPane, type TerminalPaneHandle } from './TerminalPane';

interface SplitViewProps {
  node: SplitNode;
  activePaneId: string;
  zoomedPaneId?: string | null;
  isSplitRoot?: boolean;
  isTabActive: boolean;
  searchOpen: boolean;
  envTag?: EnvTag | null;
  mcpClientName?: string | null;
  broadcastState?: BroadcastTabState;
  isDragOver?: boolean;
  sessions: Record<string, SessionInfo>;
  connectionLogs: Record<string, ConnectionLogEntry[]>;
  commandBlocks: Record<string, CommandBlock[]>;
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
  onToggleRecording?: (sessionId: string) => void;
  onNotify?: (text: string, tone?: 'ok' | 'info' | 'warn' | 'danger') => void;
  onRegisterHandle?: (sessionId: string, handle: TerminalPaneHandle | null) => void;
  onFirstOutput?: (sessionId: string) => void;
}

function subtreeContainsPane(node: SplitNode, paneId: string): boolean {
  if (node.kind === 'pane') return node.id === paneId;
  return subtreeContainsPane(node.first, paneId) || subtreeContainsPane(node.second, paneId);
}

export const SplitView: React.FC<SplitViewProps> = ({
  node,
  activePaneId,
  zoomedPaneId = null,
  isSplitRoot,
  isTabActive,
  searchOpen,
  envTag,
  mcpClientName,
  broadcastState,
  isDragOver = false,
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
  onToggleRecording,
  onNotify,
  onRegisterHandle,
  onFirstOutput,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const splitActive = isSplitRoot ?? collectPanes(node).length > 1;

  if (node.kind === 'pane') {
    const bcMode = broadcastState?.mode ?? 'off';
    const isBroadcastTarget =
      bcMode === 'all' ||
      (bcMode === 'selected' && Boolean(broadcastState?.selectedPaneIds.includes(node.id)));
    return (
      <TerminalPane
        paneId={node.id}
        sessionId={node.sessionId}
        sessionInfo={sessions[node.sessionId]}
        connectionLogs={connectionLogs[node.sessionId] ?? []}
        commandBlocks={commandBlocks[node.sessionId] ?? []}
        isTabActive={isTabActive}
        isPaneFocused={activePaneId === node.id}
        isSplitPane={splitActive}
        isZoomed={zoomedPaneId === node.id}
        broadcastMode={bcMode}
        isBroadcastTarget={isBroadcastTarget}
        isDragOver={isDragOver && activePaneId === node.id}
        envTag={envTag}
        mcpClientName={mcpClientName}
        searchOpen={searchOpen}
        settings={settings}
        theme={theme}
        t={t}
        onFocusPane={onFocusPane}
        onToggleZoom={onToggleZoomPane ? () => onToggleZoomPane(node.id) : undefined}
        onToggleBroadcastPane={
          onToggleBroadcastPane ? () => onToggleBroadcastPane(node.id) : undefined
        }
        onBroadcastInput={
          onBroadcastInput ? (data) => onBroadcastInput(node.id, data) : undefined
        }
        onCloseSearch={onCloseSearch}
        onRequestPasteConfirm={onRequestPasteConfirm}
        onReopenPane={onReopenPane}
        onReconnectSsh={onReconnectSsh}
        onClosePane={onClosePane}
        onOpenSftp={onOpenSftp}
        onToggleRecording={onToggleRecording}
        onNotify={onNotify}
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
    const container = containerRef.current;
    if (!container) return;
    const rect = container.getBoundingClientRect();
    const target = e.currentTarget;
    target.setPointerCapture(e.pointerId);

    const onMove = (ev: PointerEvent) => {
      const ratio = isHorizontal
        ? (ev.clientX - rect.left) / rect.width
        : (ev.clientY - rect.top) / rect.height;
      onResizeSplit(node.id, ratio);
    };
    const onUp = () => {
      target.removeEventListener('pointermove', onMove);
      target.removeEventListener('pointerup', onUp);
      target.removeEventListener('pointercancel', onUp);
    };
    target.addEventListener('pointermove', onMove);
    target.addEventListener('pointerup', onUp);
    target.addEventListener('pointercancel', onUp);
  };

  return (
    <div
      ref={containerRef}
      className={`split-container ${isHorizontal ? 'split-horizontal' : 'split-vertical'}`}
    >
      <div
        className="split-child"
        style={{
          flex: hideSecond ? 1 : node.ratio,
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
          mcpClientName={mcpClientName}
          broadcastState={broadcastState}
          isDragOver={isDragOver}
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
          onToggleRecording={onToggleRecording}
          onNotify={onNotify}
          onRegisterHandle={onRegisterHandle}
          onFirstOutput={onFirstOutput}
        />
      </div>
      {!hideFirst && !hideSecond && (
        <div
          className={`split-divider ${isHorizontal ? 'divider-horizontal' : 'divider-vertical'}`}
          onPointerDown={handlePointerDown}
          onDoubleClick={() => onResizeSplit(node.id, 0.5)}
        />
      )}
      <div
        className="split-child"
        style={{
          flex: hideFirst ? 1 : 1 - node.ratio,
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
          mcpClientName={mcpClientName}
          broadcastState={broadcastState}
          isDragOver={isDragOver}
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
          onToggleRecording={onToggleRecording}
          onNotify={onNotify}
          onRegisterHandle={onRegisterHandle}
          onFirstOutput={onFirstOutput}
        />
      </div>
    </div>
  );
};
