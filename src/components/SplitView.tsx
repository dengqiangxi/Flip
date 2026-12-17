import React, { useRef } from 'react';
import type {
  AppSettings,
  CommandBlock,
  ConnectionLogEntry,
  PasteConfirmation,
  SessionInfo,
  SplitNode,
  ThemeDefinition,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { TerminalPane, type TerminalPaneHandle } from './TerminalPane';

interface SplitViewProps {
  node: SplitNode;
  activePaneId: string;
  isTabActive: boolean;
  searchOpen: boolean;
  sessions: Record<string, SessionInfo>;
  connectionLogs: Record<string, ConnectionLogEntry[]>;
  commandBlocks: Record<string, CommandBlock[]>;
  settings: AppSettings;
  theme: ThemeDefinition;
  t: (key: I18nKey) => string;
  onFocusPane: (paneId: string) => void;
  onResizeSplit: (splitId: string, ratio: number) => void;
  onCloseSearch: () => void;
  onRequestPasteConfirm: (req: PasteConfirmation) => void;
  onReopenPane: (paneId: string) => void;
  onReconnectSsh: (sessionId: string) => void;
  onClosePane: (paneId: string) => void;
  onOpenSftp?: (hostId: string, sessionId: string, cwd?: string | null) => void;
  onToggleRecording?: (sessionId: string) => void;
  onRegisterHandle?: (sessionId: string, handle: TerminalPaneHandle | null) => void;
  onFirstOutput?: (sessionId: string) => void;
}

export const SplitView: React.FC<SplitViewProps> = ({
  node,
  activePaneId,
  isTabActive,
  searchOpen,
  sessions,
  connectionLogs,
  commandBlocks,
  settings,
  theme,
  t,
  onFocusPane,
  onResizeSplit,
  onCloseSearch,
  onRequestPasteConfirm,
  onReopenPane,
  onReconnectSsh,
  onClosePane,
  onOpenSftp,
  onToggleRecording,
  onRegisterHandle,
  onFirstOutput,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);

  if (node.kind === 'pane') {
    return (
      <TerminalPane
        paneId={node.id}
        sessionId={node.sessionId}
        sessionInfo={sessions[node.sessionId]}
        connectionLogs={connectionLogs[node.sessionId] ?? []}
        commandBlocks={commandBlocks[node.sessionId] ?? []}
        isTabActive={isTabActive}
        isPaneFocused={activePaneId === node.id}
        searchOpen={searchOpen}
        settings={settings}
        theme={theme}
        t={t}
        onFocusPane={onFocusPane}
        onCloseSearch={onCloseSearch}
        onRequestPasteConfirm={onRequestPasteConfirm}
        onReopenPane={onReopenPane}
        onReconnectSsh={onReconnectSsh}
        onClosePane={onClosePane}
        onOpenSftp={onOpenSftp}
        onToggleRecording={onToggleRecording}
        onRegisterHandle={onRegisterHandle}
        onFirstOutput={onFirstOutput}
      />
    );
  }

  const isHorizontal = node.direction === 'horizontal';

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
      <div className="split-child" style={{ flex: node.ratio }}>
        <SplitView
          node={node.first}
          activePaneId={activePaneId}
          isTabActive={isTabActive}
          searchOpen={searchOpen}
          sessions={sessions}
          connectionLogs={connectionLogs}
          commandBlocks={commandBlocks}
          settings={settings}
          theme={theme}
          t={t}
          onFocusPane={onFocusPane}
          onResizeSplit={onResizeSplit}
          onCloseSearch={onCloseSearch}
          onRequestPasteConfirm={onRequestPasteConfirm}
          onReopenPane={onReopenPane}
          onReconnectSsh={onReconnectSsh}
          onClosePane={onClosePane}
          onOpenSftp={onOpenSftp}
          onToggleRecording={onToggleRecording}
          onRegisterHandle={onRegisterHandle}
          onFirstOutput={onFirstOutput}
        />
      </div>
      <div
        className={`split-divider ${isHorizontal ? 'divider-horizontal' : 'divider-vertical'}`}
        onPointerDown={handlePointerDown}
        onDoubleClick={() => onResizeSplit(node.id, 0.5)}
      />
      <div className="split-child" style={{ flex: 1 - node.ratio }}>
        <SplitView
          node={node.second}
          activePaneId={activePaneId}
          isTabActive={isTabActive}
          searchOpen={searchOpen}
          sessions={sessions}
          connectionLogs={connectionLogs}
          commandBlocks={commandBlocks}
          settings={settings}
          theme={theme}
          t={t}
          onFocusPane={onFocusPane}
          onResizeSplit={onResizeSplit}
          onCloseSearch={onCloseSearch}
          onRequestPasteConfirm={onRequestPasteConfirm}
          onReopenPane={onReopenPane}
          onReconnectSsh={onReconnectSsh}
          onClosePane={onClosePane}
          onOpenSftp={onOpenSftp}
          onToggleRecording={onToggleRecording}
          onRegisterHandle={onRegisterHandle}
          onFirstOutput={onFirstOutput}
        />
      </div>
    </div>
  );
};
