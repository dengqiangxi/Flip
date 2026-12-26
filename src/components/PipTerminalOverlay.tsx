import React, { useEffect, useRef, useState } from 'react';
import { IconButton } from './ui/Controls';
import {
  ArrowUpRight,
  ChevronDown,
  ChevronUp,
  EyeOff,
  Inbox,
  PictureInPicture2,
  X,
} from 'lucide-react';
import type {
  AppSettings,
  CommandBlock,
  ConnectionLogEntry,
  FaultHandoffBundle,
  HostProtectionMode,
  HostRecord,
  ParkedPaneEntry,
  PasteConfirmation,
  SessionInfo,
  ThemeDefinition,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { inferHostEnv } from './Sidebar';
import { TerminalHostSlot, useTerminalHostPool } from './TerminalHostPool';
import { TerminalPane, type TerminalPaneHandle } from './TerminalPane';

interface PipTerminalOverlayProps {
  pipPane: ParkedPaneEntry;
  sessionInfo?: SessionInfo;
  hosts: HostRecord[];
  connectionLogs?: ConnectionLogEntry[];
  commandBlocks?: CommandBlock[];
  settings: AppSettings;
  theme: ThemeDefinition;
  t: (key: I18nKey) => string;
  onCollapsedChange?: (collapsed: boolean) => void;
  onRestoreToTab: () => void;
  onPark: () => void;
  onCloseSession: () => void;
  onRequestPasteConfirm: (req: PasteConfirmation) => void;
  onReconnectSsh: (sessionId: string) => void;
  onOpenSftp?: (hostId: string, sessionId: string, cwd?: string | null) => void;
  onToggleRecording?: (sessionId: string) => void;
  onTogglePrivateMode?: (sessionId: string) => void;
  onNotify?: (text: string, tone?: 'ok' | 'info' | 'warn' | 'danger') => void;
  onExplainError?: (structuredContext: string) => void;
  onFaultHandoff?: (bundle: FaultHandoffBundle) => void;
  onSnippetSaved?: () => void;
  onRegisterHandle?: (sessionId: string, handle: TerminalPaneHandle | null) => void;
}

const PipTerminalOverlayInner: React.FC<PipTerminalOverlayProps> = ({
  pipPane,
  sessionInfo,
  hosts,
  connectionLogs,
  commandBlocks,
  settings,
  theme,
  t,
  onCollapsedChange,
  onRestoreToTab,
  onPark,
  onCloseSession,
  onRequestPasteConfirm,
  onReconnectSsh,
  onOpenSftp,
  onToggleRecording,
  onTogglePrivateMode,
  onNotify,
  onExplainError,
  onFaultHandoff,
  onSnippetSaved,
  onRegisterHandle,
}) => {
  const hostPool = useTerminalHostPool();
  const [collapsed, setCollapsed] = useState(false);

  useEffect(() => {
    onCollapsedChange?.(collapsed);
  }, [collapsed, onCollapsedChange]);
  const [size, setSize] = useState({ width: 540, height: 330 });
  const [offset, setOffset] = useState({ right: 18, bottom: 20 });

  useEffect(() => {
    const clampToViewport = () => {
      const maxW = Math.max(360, Math.floor(window.innerWidth * 0.85));
      const maxH = Math.max(210, Math.floor(window.innerHeight * 0.78));
      setSize((s) => ({
        width: Math.min(s.width, maxW),
        height: Math.min(s.height, maxH),
      }));
      const maxRight = Math.max(8, window.innerWidth - 260);
      const maxBottom = Math.max(8, window.innerHeight - 90);
      setOffset((o) => ({
        right: Math.max(8, Math.min(maxRight, o.right)),
        bottom: Math.max(8, Math.min(maxBottom, o.bottom)),
      }));
    };
    window.addEventListener('resize', clampToViewport);
    return () => window.removeEventListener('resize', clampToViewport);
  }, []);
  const dragRef = useRef<{
    startX: number;
    startY: number;
    startRight: number;
    startBottom: number;
  } | null>(null);
  const resizeRef = useRef<{
    startX: number;
    startY: number;
    startW: number;
    startH: number;
  } | null>(null);

  const paneHost = sessionInfo?.hostId
    ? hosts.find((h) => h.id === sessionInfo.hostId)
    : undefined;
  const envTag = paneHost
    ? inferHostEnv(paneHost)
    : sessionInfo?.kind === 'local'
      ? 'local'
      : (pipPane.envTag ?? null);
  const protectionMode: HostProtectionMode = paneHost?.effectiveProtectionMode ?? 'standard';
  const isPrivate = Boolean(sessionInfo?.privateMode ?? pipPane.privateMode);
  const title = sessionInfo?.title || pipPane.title;
  const progStatus = sessionInfo?.programStatus;

  const activePointerCleanupRef = useRef<(() => void) | null>(null);
  useEffect(() => {
    return () => {
      activePointerCleanupRef.current?.();
      activePointerCleanupRef.current = null;
    };
  }, []);

  const startDrag = (e: React.PointerEvent<HTMLDivElement>) => {
    if ((e.target as HTMLElement).closest('button')) return;
    e.preventDefault();
    activePointerCleanupRef.current?.();
    const target = e.currentTarget;
    target.setPointerCapture(e.pointerId);
    document.body.classList.add('is-flip-dragging');
    dragRef.current = {
      startX: e.clientX,
      startY: e.clientY,
      startRight: offset.right,
      startBottom: offset.bottom,
    };
    const onMove = (ev: PointerEvent) => {
      if (!dragRef.current) return;
      const dx = ev.clientX - dragRef.current.startX;
      const dy = ev.clientY - dragRef.current.startY;
      const maxRight = Math.max(12, window.innerWidth - 260);
      const maxBottom = Math.max(12, window.innerHeight - 90);
      setOffset({
        right: Math.max(8, Math.min(maxRight, dragRef.current.startRight - dx)),
        bottom: Math.max(8, Math.min(maxBottom, dragRef.current.startBottom - dy)),
      });
    };
    const cleanup = () => {
      dragRef.current = null;
      document.body.classList.remove('is-flip-dragging');
      target.removeEventListener('pointermove', onMove);
      target.removeEventListener('pointerup', cleanup);
      target.removeEventListener('pointercancel', cleanup);
      target.removeEventListener('lostpointercapture', cleanup);
      activePointerCleanupRef.current = null;
    };
    activePointerCleanupRef.current = cleanup;
    target.addEventListener('pointermove', onMove);
    target.addEventListener('pointerup', cleanup);
    target.addEventListener('pointercancel', cleanup);
    target.addEventListener('lostpointercapture', cleanup);
  };

  const startResize = (e: React.PointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    activePointerCleanupRef.current?.();
    const target = e.currentTarget;
    target.setPointerCapture(e.pointerId);
    document.body.classList.add('is-pip-resizing');
    resizeRef.current = {
      startX: e.clientX,
      startY: e.clientY,
      startW: size.width,
      startH: size.height,
    };
    const onMove = (ev: PointerEvent) => {
      if (!resizeRef.current) return;
      const dx = resizeRef.current.startX - ev.clientX;
      const dy = resizeRef.current.startY - ev.clientY;
      const maxW = Math.max(420, Math.floor(window.innerWidth * 0.85));
      const maxH = Math.max(260, Math.floor(window.innerHeight * 0.78));
      setSize({
        width: Math.max(360, Math.min(maxW, resizeRef.current.startW + dx)),
        height: Math.max(210, Math.min(maxH, resizeRef.current.startH + dy)),
      });
    };
    const cleanup = () => {
      resizeRef.current = null;
      document.body.classList.remove('is-pip-resizing');
      target.removeEventListener('pointermove', onMove);
      target.removeEventListener('pointerup', cleanup);
      target.removeEventListener('pointercancel', cleanup);
      target.removeEventListener('lostpointercapture', cleanup);
      activePointerCleanupRef.current = null;
    };
    activePointerCleanupRef.current = cleanup;
    target.addEventListener('pointermove', onMove);
    target.addEventListener('pointerup', cleanup);
    target.addEventListener('pointercancel', cleanup);
    target.addEventListener('lostpointercapture', cleanup);
  };

  const handleHeaderKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.target !== e.currentTarget) return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    const step = e.shiftKey ? 60 : 20;
    let dRight = 0;
    let dBottom = 0;
    if (e.key === 'ArrowLeft') dRight = step;
    else if (e.key === 'ArrowRight') dRight = -step;
    else if (e.key === 'ArrowUp') dBottom = step;
    else if (e.key === 'ArrowDown') dBottom = -step;
    else return;
    e.preventDefault();
    const maxRight = Math.max(12, window.innerWidth - 260);
    const maxBottom = Math.max(12, window.innerHeight - 90);
    setOffset((o) => ({
      right: Math.max(8, Math.min(maxRight, o.right + dRight)),
      bottom: Math.max(8, Math.min(maxBottom, o.bottom + dBottom)),
    }));
  };

  const handleResizeKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.target !== e.currentTarget) return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    const step = e.shiftKey ? 60 : 20;
    let dW = 0;
    let dH = 0;
    if (e.key === 'ArrowLeft') dW = step;
    else if (e.key === 'ArrowRight') dW = -step;
    else if (e.key === 'ArrowUp') dH = step;
    else if (e.key === 'ArrowDown') dH = -step;
    else return;
    e.preventDefault();
    const maxW = Math.max(420, Math.floor(window.innerWidth * 0.85));
    const maxH = Math.max(260, Math.floor(window.innerHeight * 0.78));
    setSize((s) => ({
      width: Math.max(360, Math.min(maxW, s.width + dW)),
      height: Math.max(210, Math.min(maxH, s.height + dH)),
    }));
  };

  return (
    <div
      className={`pip-overlay ${collapsed ? 'is-collapsed' : ''} ${envTag === 'prod' ? 'is-env-prod' : ''}`}
      style={{
        right: offset.right,
        bottom: offset.bottom,
        width: collapsed ? 320 : size.width,
        height: collapsed ? 38 : size.height,
      }}
    >
      {!collapsed && (
        <div
          className="pip-resize-handle"
          role="separator"
          tabIndex={0}
          aria-label={`Resize floating terminal ${title}`}
          title="Drag or use arrow keys to resize"
          onPointerDown={startResize}
          onKeyDown={handleResizeKeyDown}
        />
      )}
      <div
        className="pip-header"
        role="group"
        tabIndex={0}
        aria-label={`Move floating terminal ${title}`}
        onPointerDown={startDrag}
        onKeyDown={handleHeaderKeyDown}
      >
        <div className="pip-header-left">
          <PictureInPicture2 size={12} strokeWidth={1.9} />
          <span
            className={
              progStatus && progStatus !== 'idle'
                ? `program-status-dot is-ps-${progStatus}`
                : `status-dot status-${sessionInfo?.state ?? 'running'}`
            }
          />
          {envTag === 'prod' && <span className="tab-prod-badge">PROD</span>}
          {isPrivate && <EyeOff size={11} />}
          <span className="pip-title truncate" title={title}>
            {title}
          </span>
          {!isPrivate && sessionInfo?.programStatusMessage && (
            <span className="pip-status-msg truncate">
              {sessionInfo.programStatusMessage}
            </span>
          )}
        </div>
        <div className="pip-header-actions">
          <button
            type="button"
            className="micro-action-btn"
            title={collapsed ? t('pip.expand') : t('pip.collapse')}
            onClick={() => setCollapsed((v) => !v)}
          >
            {collapsed ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
          </button>
          <IconButton
            label={t('pip.restoreTab')}
            className="micro-action-btn"
            title={t('pip.restoreTab')}
            onClick={onRestoreToTab}
          >
            <ArrowUpRight size={12} />
          </IconButton>
          <IconButton
            label={t('pip.park')}
            className="micro-action-btn"
            title={t('pip.park')}
            onClick={onPark}
          >
            <Inbox size={12} />
          </IconButton>
          <IconButton
            label={t('park.closeSession')}
            className="micro-action-btn text-danger"
            title={t('park.closeSession')}
            onClick={onCloseSession}
          >
            <X size={12} />
          </IconButton>
        </div>
      </div>

      <div
        className="pip-body"
        style={{
          display: collapsed ? 'none' : 'flex',
        }}
      >
        {hostPool ? (
          <TerminalHostSlot
            sessionId={pipPane.sessionId}
            isVisible={!collapsed}
            isFocused={!collapsed}
          />
        ) : (
          <TerminalPane
            paneId={`pip-${pipPane.sessionId}`}
            sessionId={pipPane.sessionId}
            sessionInfo={sessionInfo}
            connectionLogs={connectionLogs}
            commandBlocks={commandBlocks}
            isTabActive={!collapsed}
            isPaneFocused={!collapsed}
            isPip
            envTag={envTag}
            protectionMode={protectionMode}
            searchOpen={false}
            settings={settings}
            theme={theme}
            t={t}
            onFocusPane={() => {}}
            onCloseSearch={() => {}}
            onRequestPasteConfirm={onRequestPasteConfirm}
            onReopenPane={() => {}}
            onReconnectSsh={onReconnectSsh}
            onClosePane={onCloseSession}
            onOpenSftp={onOpenSftp}
            onToggleRecording={onToggleRecording}
            onTogglePrivateMode={onTogglePrivateMode}
            onNotify={onNotify}
            onExplainError={onExplainError}
            onFaultHandoff={onFaultHandoff}
            onSnippetSaved={onSnippetSaved}
            onRegisterHandle={onRegisterHandle}
          />
        )}
      </div>
    </div>
  );
};

export const PipTerminalOverlay = React.memo(PipTerminalOverlayInner);
PipTerminalOverlay.displayName = 'PipTerminalOverlay';
