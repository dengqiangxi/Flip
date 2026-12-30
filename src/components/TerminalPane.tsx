import { ignoreRowKey } from '../lib/inputHygiene';
import { useKeyedValue } from '../lib/keyedStore';
import { shouldPassShortcutToApp } from '../lib/shortcuts';
import { hitTestPaneDragTarget } from '../lib/tabDragHitTest';
import { sharedWebglContextPool } from '../lib/webglPool';
import {
  commandBlocksStore,
  connectionLogsStore,
  sessionInfoStore,
  terminalDimsStore,
} from '../state/terminalStores';
import React, { lazy, Suspense, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowRightLeft,
  ArrowUp,
  BookmarkPlus,
  Check,
  Circle,
  Columns2,
  Copy,
  Cpu,
  Download,
  Eraser,
  ExternalLink,
  EyeOff,
  FolderOpen,
  GitCompare,
  History,
  Inbox,
  Layers,
  Lock,
  Maximize2,
  Minimize2,
  PictureInPicture2,
  Radio,
  Rows2,
  ScrollText,
  Search,
  Shield,
  Sparkles,
  Table2,
  Unlink,
  Unlock,
  Upload,
  X,
} from 'lucide-react';
import { Terminal, type ILink, type IMarker } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { SearchAddon } from '@xterm/addon-search';
import { WebglAddon } from '@xterm/addon-webgl';
import '@xterm/xterm/css/xterm.css';

import type {
  AppSettings,
  CommandBlock,
  CommandBlockDetail,
  CommandHistoryRecord,
  ConnectionLogEntry,
  EnvTag,
  EphemeralForwardInfo,
  FaultHandoffBundle,
  FlipErrorPayload,
  HostProtectionMode,
  MediaPreviewKind,
  PasteConfirmation,
  PathCompletionEntry,
  RemoteHostStats,
  SessionInfo,
  SplitDropPlacement,
  TempProtectionUnlockStatus,
  ThemeDefinition,
  TmuxAttachConfig,
  TmuxWorkspaceRestoreRef,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { Dialog, Drawer } from './ui/Dialog';
import {
  ackTerminalOutput,
  buildFaultHandoff,
  clipboardReadText,
  clipboardWriteText,
  completeSessionPath,
  dispatchAutomatedInput,
  exportTextFile,
  getCommandBlockDetail,
  getCommandBlocks,
  getSessionHostStats,
  getSessionTempUnlock,
  grantSessionTempUnlock,
  listSessionEphemeralForwards,
  onEphemeralPfChanged,
  openExternalUrl,
  openLocalFileSafe,
  redactCheckText,
  releaseAuxSftp,
  resizeSession,
  revealInFinder,
  revokeSessionTempUnlock,
  saveSnippet,
  searchCommandHistory,
  sendTerminalCd,
  sendTerminalInput,
  sessionAttach,
  sessionDetach,
  sftpClose,
  sftpDownloadPath,
  sftpOpen,
  startEphemeralLocalForward,
  statSessionPath,
  stopEphemeralLocalForward,
  tmuxCcDetach,
  tmuxCcNewWindow,
  tmuxDetachSession,
} from '../lib/ipc';
import {
  computeAutocompleteItems,
  computeGhostSuggestion,
  extractNextGhostSegment,
  extractTypedCommandFromLine,
  resolveAutocompleteMode,
  type AutocompleteItem,
} from '../lib/autocomplete';
import {
  computePathInsertDelta,
  decidePathTabOutcome,
  filterPathPopupEntries,
  isPathTabSnapshotStillValid,
  parsePathTabContext,
  type PathTabSnapshot,
} from '../lib/pathCompletion';
import {
  classifyHttpUrl,
  classifyPreviewableMediaKind,
  extractLogicalLineWithCoords,
  logicalSpanToBufferRange,
  MAX_MEDIA_PREVIEW_BYTES,
  parseLogicalLineLinks,
  resolveClickedPath,
  rewriteUrlForLocalForward,
  type ParsedTerminalLink,
} from '../lib/terminalLinks';
import {
  computeOptionClickCursorMoves,
  findNextPromptJumpTarget,
  resolveTerminalKeyAction,
} from '../lib/terminalKeymap';
import { useAnimatedPresence, useRetainedValue } from '../lib/useAnimatedPresence';
import {
  appendRecentText,
  createRecentTextBuffer,
  readRecentText,
  resetRecentText,
  type RecentTextBuffer,
} from '../lib/recentText';
import {
  applyAnsiHighlight,
  compileHighlightRules,
  normalizeStaleZshPromptSp,
} from '../lib/highlighter';
import { buildXtermTheme } from '../lib/theme';
import {
  buildFailedBlockExplainContext,
  computeLineDiff,
  decodeOsc1337FlipCommand,
  findStickyCommandBlock,
  formatFoldedBlockPreview,
  getLensDisplayTitle,
  getLensShortLabel,
  type LiveOscCommandSpan,
  type StickyCommandMatch,
} from '../lib/commandBlocks';
import { AutocompletePopup, getAutocompleteOptionId } from './AutocompletePopup';
import { GhostOverlay } from './GhostOverlay';
import { ghostOverlayStatesEqual, type GhostOverlayState } from '../lib/ghostOverlay';
import { createValueStore } from '../lib/valueStore';
import { PathCompletionPopup, getPathCompletionOptionId } from './PathCompletionPopup';
import { EnvironmentBadge, IconButton } from './ui/Controls';
import type {
  TerminalLinkHoverState,
  TerminalLinkPopoverData,
} from './TerminalLinkPopover';

const CommandLensCard = lazy(() =>
  import('./CommandLensCard').then((m) => ({ default: m.CommandLensCard })),
);
const InlineSftpDrawer = lazy(() =>
  import('./InlineSftpDrawer').then((m) => ({ default: m.InlineSftpDrawer })),
);
const MediaPreviewModal = lazy(() =>
  import('./MediaPreviewModal').then((m) => ({ default: m.MediaPreviewModal })),
);
const SftpEditorModal = lazy(() =>
  import('./SftpEditorModal').then((m) => ({ default: m.SftpEditorModal })),
);
const TerminalLinkHoverCapsule = lazy(() =>
  import('./TerminalLinkPopover').then((m) => ({ default: m.TerminalLinkHoverCapsule })),
);
const TerminalLinkPopover = lazy(() =>
  import('./TerminalLinkPopover').then((m) => ({ default: m.TerminalLinkPopover })),
);
const TmuxDrawer = lazy(() =>
  import('./TmuxDrawer').then((m) => ({ default: m.TmuxDrawer })),
);

const EMPTY_CONNECTION_LOGS: ConnectionLogEntry[] = [];
const EMPTY_COMMAND_BLOCKS: CommandBlock[] = [];

export interface TerminalPaneHandle {
  focus: () => void;
  fitAndRefresh: (restoreFocus?: boolean) => void;
  pasteText: (text: string) => void;
  clearBuffer: () => void;
  getDimensions: () => { cols: number; rows: number };
  getRendererMode: () => 'webgl' | 'dom';
  getLineText: (lineIndex: number) => string;
  getLastBlockOutput: () => string;
  getTotalReceivedBytes: () => number;
  getRecentText: () => string;
  getSelectedText: () => string;
  getSelectionWithRange: () => { text: string; startLine?: number; endLine?: number };
  openBlockCard: (blockId: string) => void;
  subscribeRawChunk: (cb: (text: string) => void) => () => void;
}

interface TerminalPaneProps {
  paneId: string;
  tabId?: string | null;
  sessionId: string;
  sessionInfo?: SessionInfo;
  connectionLogs?: ConnectionLogEntry[];
  commandBlocks?: CommandBlock[];
  isTabActive: boolean;
  isPaneFocused: boolean;
  isSplitPane?: boolean;
  isZoomed?: boolean;
  isPip?: boolean;
  broadcastMode?: 'off' | 'all' | 'selected';
  isBroadcastTarget?: boolean;
  isDragOver?: boolean;
  draggingTabId?: string | null;
  tabDropPreviewPlacement?: SplitDropPlacement | null;
  onDropTabToSplit?: (sourceTabId: string, targetPaneId: string, placement: SplitDropPlacement) => void;
  onDetachPaneToTab?: () => void;
  onMovePaneInSplit?: (
    sourcePaneId: string,
    targetPaneId: string,
    placement: SplitDropPlacement,
  ) => void;
  onPaneDragHover?: (
    hover: { targetTabId: string; targetPaneId: string; placement: SplitDropPlacement } | null,
  ) => void;
  envTag?: EnvTag | null;
  protectionMode?: HostProtectionMode;
  mcpClientName?: string | null;
  searchOpen: boolean;
  settings: AppSettings;
  theme: ThemeDefinition;
  t: (key: I18nKey) => string;
  onFocusPane: (paneId: string) => void;
  onToggleZoom?: () => void;
  onToggleBroadcastPane?: () => void;
  onBroadcastInput?: (data: string | Uint8Array) => void;
  onCloseSearch: () => void;
  onRequestPasteConfirm: (req: PasteConfirmation) => void;
  onReopenPane: (paneId: string) => void;
  onReconnectSsh: (sessionId: string) => void;
  onClosePane: (paneId: string) => void;
  onOpenSftp?: (hostId: string, sessionId: string, cwd?: string | null) => void;
  pendingTmuxRestore?: TmuxWorkspaceRestoreRef | null;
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
  onParkPane?: () => void;
  onFloatPipPane?: () => void;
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

const ACK_BATCH_BYTES = 64 * 1024;

function formatCompactPath(raw: string, maxLen = 36): string {
  if (!raw || raw.length <= maxLen) return raw;
  const parts = raw.split('/').filter(Boolean);
  if (parts.length <= 2) {
    return `${raw.slice(0, 12)}…${raw.slice(-(maxLen - 13))}`;
  }
  const tail = parts.slice(-2).join('/');
  const head = raw.startsWith('~') ? '~' : raw.startsWith('/') ? `/${parts[0]}` : parts[0];
  const compact = `${head}/…/${tail}`;
  if (compact.length <= maxLen) return compact;
  return `…/${parts[parts.length - 1]}`.slice(0, maxLen);
}

const SSH_HANDSHAKE_STEPS: Array<{ key: string; label: string; stages: string[] }> = [
  { key: 'dns', label: 'DNS', stages: ['resolving'] },
  { key: 'tcp', label: 'TCP', stages: ['tcp_connecting', 'proxy_tunnel'] },
  { key: 'kex', label: 'KEX', stages: ['handshaking', 'host_key_verify'] },
  { key: 'auth', label: 'AUTH', stages: ['authenticating'] },
  { key: 'shell', label: 'SHELL', stages: ['opening_shell', 'connected'] },
];

function sshStageIndex(stage?: string | null): number {
  if (!stage) return 0;
  const idx = SSH_HANDSHAKE_STEPS.findIndex((s) => s.stages.includes(stage));
  return idx >= 0 ? idx : 0;
}

function statBarTone(pct: number | null): string {
  if (pct === null) return 'ok';
  if (pct >= 85) return 'danger';
  if (pct >= 65) return 'warn';
  return 'ok';
}

const TerminalPaneInner: React.FC<TerminalPaneProps> = ({
  paneId,
  tabId = null,
  sessionId,
  sessionInfo: sessionInfoProp,
  connectionLogs: connectionLogsProp,
  commandBlocks: commandBlocksProp,
  isTabActive,
  isPaneFocused,
  isSplitPane = false,
  isZoomed = false,
  isPip = false,
  broadcastMode = 'off',
  isBroadcastTarget = false,
  isDragOver = false,
  draggingTabId = null,
  tabDropPreviewPlacement = null,
  onDropTabToSplit,
  onDetachPaneToTab,
  onMovePaneInSplit,
  onPaneDragHover,
  envTag = null,
  protectionMode = 'standard',
  mcpClientName = null,
  searchOpen,
  settings,
  theme,
  t,
  onFocusPane,
  onToggleZoom,
  onToggleBroadcastPane,
  onBroadcastInput,
  onCloseSearch,
  onRequestPasteConfirm,
  onReopenPane,
  onReconnectSsh,
  onClosePane,
  onOpenSftp,
  pendingTmuxRestore,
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
  const storedSessionInfo = useKeyedValue(
    sessionInfoStore,
    sessionInfoProp === undefined ? sessionId : null,
  );
  const sessionInfo = sessionInfoProp ?? storedSessionInfo;
  const storedConnectionLogs = useKeyedValue(
    connectionLogsStore,
    connectionLogsProp === undefined ? sessionId : null,
    EMPTY_CONNECTION_LOGS,
  );
  const connectionLogs = connectionLogsProp ?? storedConnectionLogs;
  const storedCommandBlocks = useKeyedValue(
    commandBlocksStore,
    commandBlocksProp === undefined ? sessionId : null,
    EMPTY_COMMAND_BLOCKS,
  );
  const commandBlocks = commandBlocksProp ?? storedCommandBlocks;
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const searchRef = useRef<SearchAddon | null>(null);
  const webglRef = useRef<WebglAddon | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const onRequestPasteRef = useRef(onRequestPasteConfirm);
  onRequestPasteRef.current = onRequestPasteConfirm;
  const onFirstOutputRef = useRef(onFirstOutput);
  onFirstOutputRef.current = onFirstOutput;
  const onNotifyRef = useRef(onNotify);
  onNotifyRef.current = onNotify;
  const onBellRef = useRef(onBell);
  onBellRef.current = onBell;
  const onBackgroundOutputRef = useRef(onBackgroundOutput);
  onBackgroundOutputRef.current = onBackgroundOutput;
  const tRef = useRef(t);
  tRef.current = t;

  const [activeRenderer, setActiveRenderer] = useState<'webgl' | 'dom'>(
    settings.terminal.renderer,
  );
  const rendererModeRef = useRef<'webgl' | 'dom'>(settings.terminal.renderer);
  const [truncatedBanner, setTruncatedBanner] = useState(false);
  const [logsOpen, setLogsOpen] = useState(false);
  const [timelineOpen, setTimelineOpen] = useState(false);
  const [inlineSftpOpen, setInlineSftpOpen] = useState(false);
  const [tmuxDrawerOpen, setTmuxDrawerOpen] = useState(false);
  const [statsEnabled, setStatsEnabled] = useState(false);
  const isPendingTmuxPlaceholder = Boolean(pendingTmuxRestore && !sessionInfo);

  useEffect(() => {
    setTmuxDrawerOpen(false);
  }, [sessionId]);
  const [hostStats, setHostStats] = useState<RemoteHostStats | null>(null);
  const [hydratedBlocks, setHydratedBlocks] = useState<CommandBlock[] | null>(null);
  const [termDims, setTermDims] = useState<{ cols: number; rows: number }>(() => ({
    cols: sessionInfo?.cols ?? 0,
    rows: sessionInfo?.rows ?? 0,
  }));
  const publishTermDims = useCallback(
    (cols: number, rows: number) => {
      setTermDims((prev) => (prev.cols === cols && prev.rows === rows ? prev : { cols, rows }));
      if (cols > 0 && rows > 0) {
        terminalDimsStore.set(sessionId, { cols, rows });
      }
    },
    [sessionId],
  );
  const searchOpenRef = useRef(searchOpen);
  searchOpenRef.current = searchOpen;

  const isBroadcastTargetRef = useRef(isBroadcastTarget);
  isBroadcastTargetRef.current = isBroadcastTarget;
  const onBroadcastInputRef = useRef(onBroadcastInput);
  onBroadcastInputRef.current = onBroadcastInput;
  const isPaneFocusedRef = useRef(isPaneFocused);
  isPaneFocusedRef.current = isPaneFocused;
  const isTabActiveRef = useRef(isTabActive);
  isTabActiveRef.current = isTabActive;
  const hostIdRef = useRef<string | null>(sessionInfo?.hostId ?? null);
  hostIdRef.current = sessionInfo?.hostId ?? null;
  const cwdRef = useRef<string | null>(sessionInfo?.cwd ?? null);
  cwdRef.current = sessionInfo?.cwd ?? null;
  const lastProtectionToastAtRef = useRef<number>(0);
  const openLensCardRef = useRef<(blockId: string) => void>(() => {});

  // Human-GUI-only temporary protection unlock state (v0.2 M2)
  const [tempUnlock, setTempUnlock] = useState<TempProtectionUnlockStatus | null>(null);
  const [unlockRemainingSecs, setUnlockRemainingSecs] = useState<number>(0);
  const isProtectedHost = protectionMode === 'guarded' || protectionMode === 'strict_readonly';

  useEffect(() => {
    if (!isProtectedHost) {
      setTempUnlock(null);
      setUnlockRemainingSecs(0);
      return;
    }
    let alive = true;
    void getSessionTempUnlock(sessionId)
      .then((st) => {
        if (!alive) return;
        setTempUnlock(st);
        setUnlockRemainingSecs(st?.remainingSecs ?? 0);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [sessionId, isProtectedHost]);

  useEffect(() => {
    if (!tempUnlock) return;
    const timer = window.setInterval(() => {
      const rem = Math.max(0, Math.ceil((tempUnlock.expiresAtEpochMs - Date.now()) / 1000));
      setUnlockRemainingSecs(rem);
      if (rem <= 0) {
        setTempUnlock(null);
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [tempUnlock]);

  const handleToggleTempUnlock = useCallback(async () => {
    try {
      if (tempUnlock) {
        await revokeSessionTempUnlock(sessionId);
        setTempUnlock(null);
        setUnlockRemainingSecs(0);
        onNotifyRef.current?.(t('protect.relock'), 'info');
      } else {
        const st = await grantSessionTempUnlock(sessionId, 900);
        setTempUnlock(st);
        setUnlockRemainingSecs(st.remainingSecs);
        onNotifyRef.current?.(t('protect.unlockedHint'), 'warn');
      }
    } catch (err) {
      const detail = (err as { detail?: string })?.detail || String(err);
      onNotifyRef.current?.(detail, 'danger');
    }
  }, [sessionId, tempUnlock, t]);

  // Command Autocomplete popup (explicit Ctrl+Space only) + Inline Ghost Text (default mode)
  const [acState, setAcState] = useState<{
    items: AutocompleteItem[];
    selectedIndex: number;
    left: number;
    top: number;
    placeAbove: boolean;
  } | null>(null);
  const acStateRef = useRef(acState);
  acStateRef.current = acState;

  // Ghost suggestion state lives in an external store rendered by <GhostOverlay>, so the
  // per-keystroke / per-echo updates never re-render this (very large) component.
  const [ghostStore] = useState(() =>
    createValueStore<GhostOverlayState | null>(null, ghostOverlayStatesEqual),
  );
  const ghostStateRef = useRef<GhostOverlayState | null>(null);
  const publishGhost = useCallback(
    (next: GhostOverlayState | null) => {
      ghostStateRef.current = next;
      ghostStore.set(next);
    },
    [ghostStore],
  );

  const [promptJumpFlash, setPromptJumpFlash] = useState<{
    id: number;
    left: number;
    top: number;
    width: number;
    height: number;
    badge: string;
  } | null>(null);
  const promptJumpTimerRef = useRef<number | null>(null);
  const promptJumpSeqRef = useRef(0);
  const promptMarkersRef = useRef<IMarker[]>([]);
  const activePromptJumpLineRef = useRef<number | null>(null);
  const suppressScrollJumpResetRef = useRef(false);
  const optionMouseDownRef = useRef<{ clientX: number; clientY: number } | null>(null);

  const protectionModeRef = useRef(protectionMode);
  protectionModeRef.current = protectionMode;

  const historyCacheRef = useRef<CommandHistoryRecord[]>([]);
  const oscPromptAnchorRef = useRef<{ absLine: number; col: number } | null>(null);
  const isCommandExecutingRef = useRef(false);
  const acSuppressedRef = useRef(false);
  const lastUserInputAtRef = useRef(0);
  const acTimerRef = useRef<number | null>(null);
  const acRafRef = useRef<number | null>(null);

  type CursorGrid = {
    originX: number;
    originY: number;
    screenWidth: number;
    screenHeight: number;
    cellW: number;
    cellH: number;
    paneWidth: number;
    paneHeight: number;
  };
  // Layout reads (querySelector + 2x getBoundingClientRect) used to run on every keystroke and
  // every echo while ghost autocomplete is on. Cache them; invalidated by the host
  // ResizeObserver, by any grid/font/DPR change (cache key) and by a short TTL as a safety net.
  const gridCacheRef = useRef<{ key: string; at: number; grid: CursorGrid } | null>(null);

  const measureCursorGrid = useCallback((): CursorGrid | null => {
    const term = termRef.current;
    const hostEl = containerRef.current;
    if (!term || !hostEl) return null;
    const ts = settingsRef.current.terminal;
    const cacheKey = `${term.cols}x${term.rows}|${window.devicePixelRatio}|${ts.fontFamily}|${ts.fontSize}|${ts.lineHeight}|${ts.paddingPx}`;
    const cached = gridCacheRef.current;
    const now = performance.now();
    if (cached && cached.key === cacheKey && now - cached.at < 1000) {
      return cached.grid;
    }
    const screenEl = hostEl.querySelector('.xterm-screen') as HTMLElement | null;
    const paneEl = hostEl.offsetParent as HTMLElement | null;
    if (screenEl && paneEl) {
      const paneRect = paneEl.getBoundingClientRect();
      const screenRect = screenEl.getBoundingClientRect();
      if (screenRect.width > 0 && screenRect.height > 0) {
        const grid: CursorGrid = {
          originX: screenRect.left - paneRect.left,
          originY: screenRect.top - paneRect.top,
          screenWidth: screenRect.width,
          screenHeight: screenRect.height,
          cellW: screenRect.width / Math.max(1, term.cols),
          cellH: screenRect.height / Math.max(1, term.rows),
          paneWidth: paneRect.width,
          paneHeight: paneRect.height,
        };
        gridCacheRef.current = { key: cacheKey, at: now, grid };
        return grid;
      }
    }
    gridCacheRef.current = null;
    const hostRect = hostEl.getBoundingClientRect();
    const pad = settingsRef.current.terminal.paddingPx ?? 12;
    const innerW = Math.max(1, hostRect.width - pad * 2);
    const innerH = Math.max(1, hostRect.height - pad * 2);
    return {
      originX: hostEl.offsetLeft + pad,
      originY: hostEl.offsetTop + pad,
      screenWidth: innerW,
      screenHeight: innerH,
      cellW: innerW / Math.max(1, term.cols),
      cellH: innerH / Math.max(1, term.rows),
      paneWidth: hostRect.width,
      paneHeight: hostRect.height,
    };
  }, []);

  const dismissGhost = useCallback(() => {
    if (ghostStateRef.current !== null) {
      publishGhost(null);
    }
  }, [publishGhost]);

  const dismissPopupOnly = useCallback(() => {
    if (acStateRef.current !== null) {
      acStateRef.current = null;
      setAcState(null);
    }
  }, []);

  const dismissAutocomplete = useCallback(() => {
    if (acTimerRef.current !== null) {
      window.clearTimeout(acTimerRef.current);
      acTimerRef.current = null;
    }
    if (acRafRef.current !== null) {
      cancelAnimationFrame(acRafRef.current);
      acRafRef.current = null;
    }
    dismissPopupOnly();
    dismissGhost();
  }, [dismissGhost, dismissPopupOnly]);

  const sendCompletionText = useCallback(
    (text: string) => {
      userInputSeqRef.current += 1;
      if (isBroadcastTargetRef.current && onBroadcastInputRef.current) {
        onBroadcastInputRef.current(text);
      } else {
        void sendTerminalInput(sessionId, text).catch((err) => {
          const code = (err as { code?: string })?.code;
          if (code === 'HOST_STRICT_READONLY_DENIED' || code === 'HOST_PROTECTED_DENIED') {
            onNotifyRef.current?.(
              code === 'HOST_STRICT_READONLY_DENIED'
                ? tRef.current('protect.blockedStrict')
                : tRef.current('protect.blockedGuarded'),
              'warn',
            );
          }
        });
      }
      termRef.current?.focus();
    },
    [sessionId],
  );
  const sendCompletionTextRef = useRef(sendCompletionText);
  sendCompletionTextRef.current = sendCompletionText;

  const acceptAutocomplete = useCallback(
    (item: AutocompleteItem) => {
      dismissAutocomplete();
      if (!item.insertText) return;
      if (item.insertText.endsWith(' ')) {
        acSuppressedRef.current = false;
        lastUserInputAtRef.current = Date.now();
      } else {
        acSuppressedRef.current = true;
      }
      sendCompletionText(item.insertText);
    },
    [dismissAutocomplete, sendCompletionText],
  );

  const acceptGhostText = useCallback(
    (text: string, remainingAfterPartial: string | null) => {
      if (!text) return;
      if (remainingAfterPartial && remainingAfterPartial.length > 0) {
        const prev = ghostStateRef.current;
        const grid = measureCursorGrid();
        if (prev && grid) {
          const stepPx = grid.cellW * text.length;
          const nextLeft = prev.left + stepPx;
          const nextMax = Math.max(0, prev.maxWidth - stepPx);
          if (nextMax >= grid.cellW * 2) {
            const nextGhost = {
              ...prev,
              insertText: remainingAfterPartial,
              left: nextLeft,
              maxWidth: nextMax,
            };
            publishGhost(nextGhost);
          } else {
            dismissGhost();
          }
        } else {
          dismissGhost();
        }
        acSuppressedRef.current = false;
        lastUserInputAtRef.current = Date.now();
      } else {
        acSuppressedRef.current = true;
        dismissGhost();
      }
      sendCompletionText(text);
    },
    [dismissGhost, measureCursorGrid, publishGhost, sendCompletionText],
  );

  const dismissGhostRef = useRef(dismissGhost);
  dismissGhostRef.current = dismissGhost;
  const acceptGhostTextRef = useRef(acceptGhostText);
  acceptGhostTextRef.current = acceptGhostText;

  const evaluateAutocompleteNow = useCallback(
    (manual = false) => {
      const term = termRef.current;
      const grid = measureCursorGrid();
      if (!term || !grid) return;

      if (!isPaneFocusedRef.current || !isTabActiveRef.current) {
        dismissAutocomplete();
        return;
      }
      if (term.buffer.active.type !== 'normal' || isCommandExecutingRef.current) {
        dismissAutocomplete();
        return;
      }

      const buf = term.buffer.active;
      const absLine = buf.baseY + buf.cursorY;
      const lineObj = buf.getLine(absLine);
      if (!lineObj) {
        dismissAutocomplete();
        return;
      }
      const fullLine = lineObj.translateToString(false);
      const beforeCursor = fullLine.slice(0, buf.cursorX);
      const afterCursor = fullLine.slice(buf.cursorX);
      const anchor =
        oscPromptAnchorRef.current && oscPromptAnchorRef.current.absLine === absLine
          ? oscPromptAnchorRef.current.col
          : null;
      const typed = extractTypedCommandFromLine(beforeCursor, anchor);

      // 1. Explicit Ctrl+Space popup (or live filtering while Ctrl+Space popup is already open)
      if (manual || acStateRef.current !== null) {
        dismissGhost();
        if (typed === null) {
          dismissPopupOnly();
          return;
        }
        const items = computeAutocompleteItems(typed, historyCacheRef.current, true, 8, {
          currentCwd: cwdRef.current,
        });
        if (items.length === 0) {
          dismissPopupOnly();
          return;
        }

        const popupW = Math.min(440, Math.max(240, grid.paneWidth - 24));
        const rawLeft = grid.originX + buf.cursorX * grid.cellW;
        const left = Math.max(8, Math.min(rawLeft, grid.paneWidth - popupW - 8));
        const cursorBottomY = grid.originY + (buf.cursorY + 1) * grid.cellH + 4;
        const placeAbove = cursorBottomY + 230 > grid.paneHeight && buf.cursorY > 5;
        const top = placeAbove
          ? Math.max(8, grid.originY + buf.cursorY * grid.cellH - 6)
          : cursorBottomY;

        const prevSelected = acStateRef.current?.selectedIndex ?? 0;
        const next = {
          items,
          selectedIndex: prevSelected < items.length ? prevSelected : 0,
          left,
          top,
          placeAbove,
        };
        acStateRef.current = next;
        setAcState(next);
        return;
      }

      // 2. Passive typing path: NEVER auto-open the floating popup.
      //    Render non-intrusive inline ghost text when in `'ghost'` mode.
      const mode = resolveAutocompleteMode(settingsRef.current.terminal);
      if (
        mode !== 'ghost' ||
        acSuppressedRef.current ||
        pathAcStateRef.current !== null ||
        scrolledUpRef.current ||
        buf.viewportY !== buf.baseY ||
        Boolean(sessionInfoRef.current?.tmuxBinding) ||
        protectionModeRef.current === 'strict_readonly'
      ) {
        dismissGhost();
        return;
      }

      // Only show ghost text when the cursor is strictly at end-of-line (never mid-line)
      if (typed === null || afterCursor.trim().length > 0) {
        dismissGhost();
        return;
      }

      const ghost = computeGhostSuggestion(typed, historyCacheRef.current, {
        currentCwd: cwdRef.current,
      });
      if (!ghost || !ghost.insertText) {
        dismissGhost();
        return;
      }

      const cursorStyle = settingsRef.current.terminal.cursorStyle;
      const cursorPad =
        cursorStyle === 'block' ? Math.ceil(grid.cellW) + 1 : cursorStyle === 'bar' ? 2 : 0;
      const left = grid.originX + buf.cursorX * grid.cellW + cursorPad;
      const top = grid.originY + buf.cursorY * grid.cellH;
      const maxWidth = Math.max(0, grid.originX + grid.screenWidth - left - 4);
      if (maxWidth < grid.cellW * 2) {
        dismissGhost();
        return;
      }

      const nextGhost: GhostOverlayState = {
        insertText: ghost.insertText,
        fullText: ghost.fullText,
        left,
        top,
        maxWidth,
        cellHeight: grid.cellH,
      };
      // Store skips identical states, so an unchanged suggestion causes no re-render at all.
      publishGhost(nextGhost);
    },
    [dismissAutocomplete, dismissGhost, dismissPopupOnly, measureCursorGrid, publishGhost],
  );

  const scheduleAutocompleteRefresh = useCallback(
    (manual = false, delayMs = 45) => {
      if (acTimerRef.current !== null) {
        window.clearTimeout(acTimerRef.current);
      }
      if (acRafRef.current !== null) {
        cancelAnimationFrame(acRafRef.current);
        acRafRef.current = null;
      }
      acTimerRef.current = window.setTimeout(() => {
        acTimerRef.current = null;
        evaluateAutocompleteNow(manual);
      }, delayMs);
    },
    [evaluateAutocompleteNow],
  );

  // Echo-driven refresh: run once on the next animation frame (coalescing all echo chunks that
  // land before it), so the ghost text is repositioned in the same frame xterm paints the echo.
  const scheduleAutocompleteRefreshOnFrame = useCallback(() => {
    if (acTimerRef.current !== null) {
      window.clearTimeout(acTimerRef.current);
      acTimerRef.current = null;
    }
    if (acRafRef.current !== null) return;
    acRafRef.current = requestAnimationFrame(() => {
      acRafRef.current = null;
      evaluateAutocompleteNow(false);
    });
  }, [evaluateAutocompleteNow]);

  const effectiveAcMode = resolveAutocompleteMode(settings.terminal);

  useEffect(() => {
    if (effectiveAcMode !== 'ghost') {
      dismissGhost();
    }
  }, [effectiveAcMode, dismissGhost]);

  // Keep a strictly host/session-scoped history cache so ghost suggestions & Ctrl+Space
  // never suggest paths or commands from unrelated servers or local macOS inside a remote host.
  useEffect(() => {
    const sessionInfo = sessionInfoRef.current;
    historyCacheRef.current = [];
    if (effectiveAcMode === 'off' || !sessionInfo) return;
    let cancelled = false;
    const req = sessionInfo.hostId
      ? searchCommandHistory('', sessionInfo.hostId, 160)
      : sessionInfo.kind === 'local'
        ? searchCommandHistory('', null, 160, { localOnly: true })
        : searchCommandHistory('', null, 160, { sessionId: sessionInfo.sessionId });
    void req
      .then((scopedHist) => {
        if (cancelled) return;
        historyCacheRef.current = scopedHist;
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [
    sessionInfo?.sessionId,
    sessionInfo?.hostId,
    sessionInfo?.kind,
    commandBlocks.length,
    effectiveAcMode,
  ]);

  const sessionInfoRef = useRef<SessionInfo | undefined>(sessionInfo);
  sessionInfoRef.current = sessionInfo;

  // Input / echo-flush sequencing for async Tab path completion (v0.6.1 P1-01)
  const userInputSeqRef = useRef(0);
  const echoFlushedInputSeqRef = useRef(0);
  const echoFlushWaitersRef = useRef<Array<() => void>>([]);
  const pathTabReqSeqRef = useRef(0);
  const pathDirCacheRef = useRef<
    Map<string, { entries: PathCompletionEntry[]; truncated: boolean; expiresAt: number }>
  >(new Map());

  interface PathAcState {
    snapshot: PathTabSnapshot;
    baseEntries: PathCompletionEntry[];
    filterInput: string;
    selectedIndex: number;
    truncated: boolean;
    left: number;
    top: number;
    placeAbove: boolean;
  }

  const [pathAcState, setPathAcState] = useState<PathAcState | null>(null);
  const pathAcStateRef = useRef<PathAcState | null>(null);
  pathAcStateRef.current = pathAcState;

  const dismissPathAc = useCallback(() => {
    if (pathAcStateRef.current !== null) {
      pathAcStateRef.current = null;
      setPathAcState(null);
    }
  }, []);

  const invalidatePathTab = useCallback(() => {
    pathTabReqSeqRef.current += 1;
    dismissPathAc();
  }, [dismissPathAc]);

  const readLivePathTabState = useCallback(
    (reqSeq: number): {
      absLine: number;
      cursorX: number;
      lineBeforeCursor: string;
      lineAfterCursor: string;
      sshConnEpoch: number;
      isFocused: boolean;
      isNormalBuffer: boolean;
      isBroadcastTarget: boolean;
      reqSeq: number;
      sessionId: string;
      userInputSeq: number;
    } | null => {
      const term = termRef.current;
      if (!term) return null;
      const buf = term.buffer.active;
      const absLine = buf.baseY + buf.cursorY;
      const lineObj = buf.getLine(absLine);
      if (!lineObj) return null;
      const fullLine = lineObj.translateToString(false);
      const lineBeforeCursor = fullLine.slice(0, buf.cursorX);
      const lineAfterCursor = fullLine.slice(buf.cursorX);
      return {
        reqSeq,
        sessionId,
        sshConnEpoch: sessionInfoRef.current?.sshConnEpoch ?? 0,
        userInputSeq: userInputSeqRef.current,
        absLine,
        cursorX: buf.cursorX,
        lineBeforeCursor,
        lineAfterCursor,
        isBroadcastTarget: isBroadcastTargetRef.current,
        isFocused: isPaneFocusedRef.current && isTabActiveRef.current,
        isNormalBuffer: buf.type === 'normal',
      };
    },
    [sessionId],
  );

  const computeCursorPopupPosition = useCallback((popupMaxW: number, popupEstH: number) => {
    const term = termRef.current;
    const hostEl = containerRef.current;
    if (!term || !hostEl) return { left: 12, top: 32, placeAbove: false };
    const buf = term.buffer.active;
    const hostRect = hostEl.getBoundingClientRect();
    const offsetLeft = hostEl.offsetLeft;
    const offsetTop = hostEl.offsetTop;
    const pad = settingsRef.current.terminal.paddingPx ?? 12;
    const innerW = Math.max(1, hostRect.width - pad * 2);
    const innerH = Math.max(1, hostRect.height - pad * 2);
    const cellW = innerW / Math.max(1, term.cols);
    const cellH = innerH / Math.max(1, term.rows);
    const popupW = Math.min(popupMaxW, Math.max(240, hostRect.width - 24));
    const rawLeft = offsetLeft + pad + buf.cursorX * cellW;
    const left = Math.max(
      offsetLeft + 8,
      Math.min(rawLeft, offsetLeft + hostRect.width - popupW - 8),
    );
    const cursorBottomY = pad + (buf.cursorY + 1) * cellH + 4;
    const placeAbove = cursorBottomY + popupEstH > hostRect.height && buf.cursorY > 5;
    const top =
      offsetTop + (placeAbove ? Math.max(8, pad + buf.cursorY * cellH - 6) : cursorBottomY);
    return { left, top, placeAbove };
  }, []);

  const sendSingleTargetTerminalDelta = useCallback(
    (delta: string) => {
      if (!delta) return;
      userInputSeqRef.current += 1;
      void sendTerminalInput(sessionId, delta).catch((err) => {
        const code = (err as { code?: string })?.code;
        if (code === 'HOST_STRICT_READONLY_DENIED' || code === 'HOST_PROTECTED_DENIED') {
          onNotifyRef.current?.(
            code === 'HOST_STRICT_READONLY_DENIED'
              ? tRef.current('protect.blockedStrict')
              : tRef.current('protect.blockedGuarded'),
            'warn',
          );
        }
      });
    },
    [sessionId],
  );

  const acceptPathCompletion = useCallback(
    (entry: PathCompletionEntry) => {
      const active = pathAcStateRef.current;
      if (!active) return;
      const { snapshot } = active;
      const live = readLivePathTabState(pathTabReqSeqRef.current);
      dismissPathAc();
      if (!live || !isPathTabSnapshotStillValid(snapshot, live)) {
        return;
      }
      const delta = computePathInsertDelta(entry, snapshot.rawBasePrefix);
      if (delta === null) {
        return;
      }
      pathTabReqSeqRef.current += 1;
      sendSingleTargetTerminalDelta(delta);
      termRef.current?.focus();
    },
    [dismissPathAc, readLivePathTabState, sendSingleTargetTerminalDelta],
  );

  const triggerPathTabCompletion = useCallback(
    (needsEchoWait: boolean) => {
      const reqSeq = ++pathTabReqSeqRef.current;
      const waitStartInputSeq = userInputSeqRef.current;
      const startEpoch = sessionInfoRef.current?.sshConnEpoch ?? 0;

      const isStillCurrent = (): boolean => {
        if (pathTabReqSeqRef.current !== reqSeq) return false;
        if (userInputSeqRef.current !== waitStartInputSeq) return false;
        if ((sessionInfoRef.current?.sshConnEpoch ?? 0) !== startEpoch) return false;
        if (sessionInfoRef.current?.state !== 'running') return false;
        if (sessionInfoRef.current?.tmuxBinding) return false;
        if (isBroadcastTargetRef.current) return false;
        if (!isPaneFocusedRef.current || !isTabActiveRef.current) return false;
        const term = termRef.current;
        if (!term || term.buffer.active.type !== 'normal' || isCommandExecutingRef.current) {
          return false;
        }
        return true;
      };

      const sendNativeTabIfStillCurrent = () => {
        if (!isStillCurrent()) return;
        pathTabReqSeqRef.current += 1;
        sendSingleTargetTerminalDelta('\t');
      };

      const runAfterEcho = async () => {
        if (needsEchoWait && echoFlushedInputSeqRef.current < waitStartInputSeq) {
          const flushed = await new Promise<boolean>((resolve) => {
            let done = false;
            const finish = (ok: boolean) => {
              if (done) return;
              done = true;
              window.clearTimeout(timer);
              resolve(ok);
            };
            const waiter = () => {
              if (!isStillCurrent()) {
                finish(false);
                return;
              }
              if (echoFlushedInputSeqRef.current >= waitStartInputSeq) {
                finish(true);
              }
            };
            echoFlushWaitersRef.current.push(waiter);
            const timer = window.setTimeout(() => {
              echoFlushWaitersRef.current = echoFlushWaitersRef.current.filter((w) => w !== waiter);
              finish(echoFlushedInputSeqRef.current >= waitStartInputSeq);
            }, 75);
          });
          if (!isStillCurrent()) return;
          if (!flushed) {
            // Echo still unconfirmed after 75ms -> transparently pass native \t
            sendNativeTabIfStillCurrent();
            return;
          }
        }

        if (!isStillCurrent()) return;
        const liveBefore = readLivePathTabState(reqSeq);
        if (!liveBefore) return;
        const anchor =
          oscPromptAnchorRef.current && oscPromptAnchorRef.current.absLine === liveBefore.absLine
            ? oscPromptAnchorRef.current.col
            : null;
        const parsed = parsePathTabContext({
          lineBeforeCursor: liveBefore.lineBeforeCursor,
          lineAfterCursor: liveBefore.lineAfterCursor,
          oscPromptCol: anchor,
          cwd: cwdRef.current,
        });
        if (!parsed) {
          sendNativeTabIfStillCurrent();
          return;
        }

        const snapshot: PathTabSnapshot = {
          reqSeq,
          sessionId,
          sshConnEpoch: liveBefore.sshConnEpoch,
          userInputSeq: liveBefore.userInputSeq,
          absLine: liveBefore.absLine,
          cursorX: liveBefore.cursorX,
          lineBeforeCursor: liveBefore.lineBeforeCursor,
          rawToken: parsed.rawToken,
          rawBasePrefix: parsed.rawBasePrefix,
          cwd: cwdRef.current ?? '',
        };

        const cacheKey = `${sessionId}:${snapshot.sshConnEpoch}:${parsed.queryDir}`;
        const now = Date.now();
        const cached = pathDirCacheRef.current.get(cacheKey);

        let entries: PathCompletionEntry[];
        let truncated: boolean;

        if (cached && cached.expiresAt > now) {
          entries = cached.entries;
          truncated = cached.truncated;
        } else {
          let res;
          try {
            res = await completeSessionPath(sessionId, parsed.queryDir, {
              dirsOnly: false,
              maxScan: 512,
              timeoutMs: 250,
            });
          } catch {
            sendNativeTabIfStillCurrent();
            return;
          }
          if (!isStillCurrent()) return;
          if (res.sshConnEpoch !== snapshot.sshConnEpoch) return;
          if (res.fallbackToShell) {
            sendNativeTabIfStillCurrent();
            return;
          }
          entries = res.entries;
          truncated = res.truncated;
          if (!res.truncated) {
            pathDirCacheRef.current.set(cacheKey, {
              entries: res.entries,
              truncated: false,
              expiresAt: Date.now() + 5000,
            });
          }
        }

        // Second-stage verification before touching PTY or rendering popup (P1-01)
        const liveAfter = readLivePathTabState(pathTabReqSeqRef.current);
        if (!liveAfter || !isPathTabSnapshotStillValid(snapshot, liveAfter)) {
          return;
        }

        const decision = decidePathTabOutcome({
          entries,
          rawBasePrefix: parsed.rawBasePrefix,
          dirsOnly: parsed.dirsOnly,
          truncated,
        });

        if (decision.kind === 'fallback') {
          sendNativeTabIfStillCurrent();
          return;
        }

        if (decision.kind === 'direct') {
          dismissGhost();
          pathTabReqSeqRef.current += 1;
          sendSingleTargetTerminalDelta(decision.insertDelta);
          return;
        }

        dismissGhost();
        const pos = computeCursorPopupPosition(400, 260);
        const nextState: PathAcState = {
          snapshot,
          baseEntries: decision.entries,
          filterInput: '',
          selectedIndex: 0,
          truncated: decision.truncated,
          left: pos.left,
          top: pos.top,
          placeAbove: pos.placeAbove,
        };
        pathAcStateRef.current = nextState;
        setPathAcState(nextState);
      };

      void runAfterEcho();
    },
    [
      computeCursorPopupPosition,
      dismissGhost,
      readLivePathTabState,
      sendSingleTargetTerminalDelta,
      sessionId,
    ],
  );

  // Invalidate pending Tab completion and clear cache on session/epoch/state/broadcast changes
  useEffect(() => {
    invalidatePathTab();
    pathDirCacheRef.current.clear();
  }, [sessionId, sessionInfo?.sshConnEpoch, invalidatePathTab]);

  useEffect(() => {
    if (sessionInfo?.state !== 'running' || isBroadcastTarget || sessionInfo?.tmuxBinding) {
      invalidatePathTab();
    }
  }, [sessionInfo?.state, isBroadcastTarget, sessionInfo?.tmuxBinding, invalidatePathTab]);

  useEffect(() => {
    if (!isPaneFocused || !isTabActive) {
      dismissAutocomplete();
      invalidatePathTab();
      if (sessionInfoRef.current?.privateMode) {
        pathDirCacheRef.current.clear();
      }
    }
  }, [isPaneFocused, isTabActive, dismissAutocomplete, invalidatePathTab]);

  const pathAcOpen = Boolean(pathAcState && isPaneFocused && isTabActive);
  const pathAcPresence = useAnimatedPresence(pathAcOpen, {
    exitMs: 130,
    reduceMotion: settings.appearance.reduceMotion,
  });
  const retainedPathAc = useRetainedValue(pathAcState, pathAcPresence.mounted);

  const acOpen = Boolean(acState && acState.items.length > 0 && isPaneFocused && isTabActive);
  const acPresence = useAnimatedPresence(acOpen, {
    exitMs: 130,
    reduceMotion: settings.appearance.reduceMotion,
  });
  const retainedAc = useRetainedValue(acState, acPresence.mounted);

  const completionIdBase = useId();
  const acIdPrefix = `${completionIdBase}-ac`;
  const acListboxId = `${acIdPrefix}-listbox`;
  const pathAcIdPrefix = `${completionIdBase}-path`;
  const pathAcListboxId = `${pathAcIdPrefix}-listbox`;

  const retainedPathAcFilteredEntries = useMemo(() => {
    if (!pathAcPresence.mounted || !retainedPathAc) return [];
    return filterPathPopupEntries(
      retainedPathAc.baseEntries,
      retainedPathAc.snapshot.rawBasePrefix,
      retainedPathAc.filterInput,
    );
  }, [pathAcPresence.mounted, retainedPathAc]);

  const activeCompletionA11y = useMemo(() => {
    if (
      acPresence.mounted &&
      acPresence.phase !== 'exiting' &&
      retainedAc &&
      retainedAc.items.length > 0
    ) {
      const idx = Math.min(Math.max(retainedAc.selectedIndex, 0), retainedAc.items.length - 1);
      const item = retainedAc.items[idx];
      return {
        listboxId: acListboxId,
        optionId: getAutocompleteOptionId(acIdPrefix, idx),
        announcement: item ? `${item.label}${item.description ? `, ${item.description}` : ''}` : '',
      };
    }
    if (
      pathAcPresence.mounted &&
      pathAcPresence.phase !== 'exiting' &&
      retainedPathAc &&
      retainedPathAcFilteredEntries.length > 0
    ) {
      const idx = Math.min(
        Math.max(retainedPathAc.selectedIndex, 0),
        retainedPathAcFilteredEntries.length - 1,
      );
      const entry = retainedPathAcFilteredEntries[idx];
      return {
        listboxId: pathAcListboxId,
        optionId: getPathCompletionOptionId(pathAcIdPrefix, idx),
        announcement: entry ? `${entry.name}${entry.isDir ? '/' : ''}` : '',
      };
    }
    return null;
  }, [
    acIdPrefix,
    acListboxId,
    acPresence.mounted,
    acPresence.phase,
    pathAcIdPrefix,
    pathAcListboxId,
    pathAcPresence.mounted,
    pathAcPresence.phase,
    retainedAc,
    retainedPathAc,
    retainedPathAcFilteredEntries,
  ]);

  useEffect(() => {
    const input = termRef.current?.textarea;
    if (!input || !activeCompletionA11y) return;
    input.setAttribute('aria-controls', activeCompletionA11y.listboxId);
    input.setAttribute('aria-activedescendant', activeCompletionA11y.optionId);
    return () => {
      input.removeAttribute('aria-controls');
      input.removeAttribute('aria-activedescendant');
    };
  }, [activeCompletionA11y]);

  const invalidatePathTabRef = useRef(invalidatePathTab);
  invalidatePathTabRef.current = invalidatePathTab;
  const acceptPathCompletionRef = useRef(acceptPathCompletion);
  acceptPathCompletionRef.current = acceptPathCompletion;
  const triggerPathTabCompletionRef = useRef(triggerPathTabCompletion);
  triggerPathTabCompletionRef.current = triggerPathTabCompletion;

  // M2: Unified Cmd+Hover capsule, Cmd+Click action popover, read-only preview, and InlineSftp target
  const [linkHover, setLinkHover] = useState<TerminalLinkHoverState | null>(null);
  const [linkPopover, setLinkPopover] = useState<TerminalLinkPopoverData | null>(null);
  const linkStatSeqRef = useRef(0);
  const [linkPreviewModal, setLinkPreviewModal] = useState<{
    mode: 'session-preview' | 'local-preview';
    path: string;
    line?: number;
    col?: number;
  } | null>(null);
  const [mediaPreviewModal, setMediaPreviewModal] = useState<{
    path: string;
    kind: MediaPreviewKind;
    expectedSizeBytes?: number | null;
  } | null>(null);
  const [inlineSftpNav, setInlineSftpNav] = useState<{
    navSeq: number;
    targetPath: string | null;
    highlightFileName: string | null;
    initialEditPath: string | null;
    initialEditLine: number | null;
  }>({
    navSeq: 0,
    targetPath: null,
    highlightFileName: null,
    initialEditPath: null,
    initialEditLine: null,
  });

  // M2 P2-03: Persistent session-scoped ephemeral loopback forwards in status bar
  const [ephemeralForwards, setEphemeralForwards] = useState<EphemeralForwardInfo[]>([]);
  const [ephemeralPfOpen, setEphemeralPfOpen] = useState(false);
  const ephemeralOriginalUrlRef = useRef<Map<string, string>>(new Map());

  const refreshEphemeralForwards = useCallback(() => {
    if (sessionInfoRef.current?.kind !== 'ssh') {
      setEphemeralForwards([]);
      return;
    }
    void listSessionEphemeralForwards(sessionId)
      .then((list) => {
        setEphemeralForwards(list);
        if (list.length === 0) setEphemeralPfOpen(false);
      })
      .catch(() => {});
  }, [sessionId]);

  useEffect(() => {
    refreshEphemeralForwards();
  }, [sessionId, sessionInfo?.state, sessionInfo?.sshConnEpoch, refreshEphemeralForwards]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void onEphemeralPfChanged((sid) => {
      if (sid === sessionId) {
        refreshEphemeralForwards();
      }
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      unlisten?.();
    };
  }, [sessionId, refreshEphemeralForwards]);

  const computeMousePopoverCoords = useCallback(
    (ev: MouseEvent, estW: number, estH: number) => {
      const hostEl = containerRef.current;
      const paneEl = hostEl?.closest('.terminal-pane') as HTMLElement | null;
      const rect = (paneEl ?? hostEl)?.getBoundingClientRect();
      if (!rect) return { left: 16, top: 36, placeAbove: false };
      const relX = ev.clientX - rect.left;
      const relY = ev.clientY - rect.top;
      const left = Math.max(8, Math.min(relX - 16, rect.width - estW - 8));
      const placeAbove = relY + estH + 14 > rect.height && relY > estH * 0.6;
      const top = placeAbove ? Math.max(8, relY - 10) : Math.min(rect.height - 28, relY + 14);
      return { left, top, placeAbove };
    },
    [],
  );

  const showLinkHover = useCallback(
    (ev: MouseEvent, link: Omit<ParsedTerminalLink, 'startIndex' | 'endIndex'>) => {
      const pos = computeMousePopoverCoords(ev, 280, 36);
      setLinkHover({
        link,
        left: pos.left,
        top: Math.max(8, pos.top - (pos.placeAbove ? 26 : 0)),
        isSsh: sessionInfoRef.current?.kind === 'ssh',
      });
    },
    [computeMousePopoverCoords],
  );

  const hideLinkHover = useCallback(() => {
    setLinkHover(null);
  }, []);

  const openLinkPopover = useCallback(
    (ev: MouseEvent, link: Omit<ParsedTerminalLink, 'startIndex' | 'endIndex'>) => {
      setLinkHover(null);
      const pos = computeMousePopoverCoords(ev, 280, 230);
      const curCwd = cwdRef.current;
      const { resolvedPath, isRelative } =
        link.kind === 'path'
          ? resolveClickedPath(link.target, curCwd)
          : { resolvedPath: link.target, isRelative: false };

      const reqSeq = ++linkStatSeqRef.current;
      const clickedMediaKind =
        link.kind === 'path' ? classifyPreviewableMediaKind(link.target) : null;
      const isLocalNow = sessionInfoRef.current?.kind !== 'ssh';
      const basePopover: TerminalLinkPopoverData = {
        link,
        resolvedPath,
        isRelative,
        cwd: curCwd,
        left: pos.left,
        top: pos.top,
        placeAbove: pos.placeAbove,
        statLoading: link.kind === 'path',
        stat: null,
        statError: null,
      };

      // For local image/PDF links, wait for fast local stat before deciding between instant
      // lightbox preview vs error/oversize popover so there is zero popover flash.
      if (!(clickedMediaKind && isLocalNow)) {
        setLinkPopover(basePopover);
      }

      if (link.kind === 'path') {
        void statSessionPath(sessionId, resolvedPath)
          .then((st) => {
            if (linkStatSeqRef.current !== reqSeq) return;
            const effectivePath = st.exists ? st.resolvedPath || resolvedPath : resolvedPath;
            const resolvedMediaKind =
              clickedMediaKind ?? classifyPreviewableMediaKind(effectivePath);
            if (
              resolvedMediaKind &&
              st.exists &&
              !st.isDir &&
              st.size > 0 &&
              st.size <= MAX_MEDIA_PREVIEW_BYTES
            ) {
              const previewPath = classifyPreviewableMediaKind(effectivePath)
                ? effectivePath
                : resolvedPath;
              setLinkPopover(null);
              setMediaPreviewModal({
                path: previewPath,
                kind: resolvedMediaKind,
                expectedSizeBytes: st.size,
              });
              return;
            }
            setLinkPopover({
              ...basePopover,
              statLoading: false,
              stat: st,
              statError: null,
            });
          })
          .catch((err) => {
            if (linkStatSeqRef.current !== reqSeq) return;
            setLinkPopover({
              ...basePopover,
              statLoading: false,
              stat: null,
              statError: (err as FlipErrorPayload)?.detail || String(err),
            });
          });
      }
    },
    [computeMousePopoverCoords, sessionId],
  );

  const showLinkHoverRef = useRef(showLinkHover);
  showLinkHoverRef.current = showLinkHover;
  const hideLinkHoverRef = useRef(hideLinkHover);
  hideLinkHoverRef.current = hideLinkHover;
  const openLinkPopoverRef = useRef(openLinkPopover);
  openLinkPopoverRef.current = openLinkPopover;

  const canSafeCdNow = useCallback((): boolean => {
    const info = sessionInfoRef.current;
    const term = termRef.current;
    if (!info || !term) return false;
    if (info.state !== 'running' || info.tmuxBinding) return false;
    if (info.shellIntegrationStatus !== 'active') return false;
    if (isCommandExecutingRef.current || term.buffer.active.type !== 'normal') return false;
    if (echoFlushedInputSeqRef.current < userInputSeqRef.current) return false;
    if (protectionMode === 'strict_readonly') return false;
    if (protectionMode === 'guarded' && !tempUnlock) return false;
    const buf = term.buffer.active;
    const absLine = buf.baseY + buf.cursorY;
    const lineObj = buf.getLine(absLine);
    if (!lineObj) return false;
    const fullLine = lineObj.translateToString(false);
    const anchor =
      oscPromptAnchorRef.current && oscPromptAnchorRef.current.absLine === absLine
        ? oscPromptAnchorRef.current.col
        : null;
    const typed = extractTypedCommandFromLine(fullLine.slice(0, buf.cursorX), anchor);
    return typed !== null && typed.trim().length === 0 && fullLine.slice(buf.cursorX).trim().length === 0;
  }, [protectionMode, tempUnlock]);

  const handleLinkForwardAndOpen = useCallback(
    (originalUrl: string, remoteHost: string, remotePort: number) => {
      void startEphemeralLocalForward(sessionId, remoteHost, remotePort)
        .then((info) => {
          ephemeralOriginalUrlRef.current.set(info.ruleId, originalUrl);
          const localUrl = rewriteUrlForLocalForward(originalUrl, info.localPort);
          refreshEphemeralForwards();
          void openExternalUrl(localUrl);
          onNotifyRef.current?.(`${tRef.current('link.forwardedOpened')}: ${localUrl}`, 'ok');
        })
        .catch((err) => {
          onNotifyRef.current?.((err as FlipErrorPayload)?.detail || String(err), 'danger');
        });
    },
    [sessionId, refreshEphemeralForwards],
  );

  const handleLinkDownloadRemote = useCallback(
    (resolvedPath: string) => {
      const hostId = sessionInfoRef.current?.hostId;
      if (!hostId) return;
      const clean = resolvedPath.replace(/\/+$/, '');
      const idx = clean.lastIndexOf('/');
      const parentDir = idx <= 0 ? '/' : clean.slice(0, idx);
      const fileName = idx <= 0 ? clean.replace(/^\//, '') : clean.slice(idx + 1);

      void (async () => {
        await releaseAuxSftp(sessionId).catch(() => {});
        let sftpId: string | null = null;
        try {
          const info = await sftpOpen({ hostId }, sessionId, false);
          sftpId = info.sftpId;
          const summary = await sftpDownloadPath(sftpId, resolvedPath, '~/Downloads', 'rename');
          if (summary.outcome === 'failed') {
            onNotifyRef.current?.(
              summary.failures?.[0]?.error || `Download failed: ${fileName}`,
              'danger',
            );
          } else {
            onNotifyRef.current?.(`Downloaded ${fileName} -> ~/Downloads`, 'ok');
          }
        } catch (err) {
          const payload = err as FlipErrorPayload;
          if (payload?.code === 'SFTP_REUSE_FALLBACK_REQUIRED') {
            // Surface explicit fallback confirmation inside InlineSftpDrawer (P1-04)
            setTimelineOpen(false);
            setLogsOpen(false);
            setTmuxDrawerOpen(false);
            setInlineSftpNav((prev) => ({
              navSeq: prev.navSeq + 1,
              targetPath: parentDir,
              highlightFileName: fileName,
              initialEditPath: null,
              initialEditLine: null,
            }));
            setInlineSftpOpen(true);
          } else {
            onNotifyRef.current?.(payload?.detail || String(err), 'danger');
          }
        } finally {
          if (sftpId) {
            await sftpClose(sftpId).catch(() => {});
            void releaseAuxSftp(sessionId).catch(() => {});
          }
        }
      })();
    },
    [sessionId],
  );

  const linkHoverPresence = useAnimatedPresence(Boolean(linkHover && !linkPopover), {
    exitMs: 110,
    reduceMotion: settings.appearance.reduceMotion,
  });
  const retainedLinkHover = useRetainedValue(linkHover, linkHoverPresence.mounted);

  const linkPopoverPresence = useAnimatedPresence(Boolean(linkPopover), {
    exitMs: 130,
    reduceMotion: settings.appearance.reduceMotion,
  });
  const retainedLinkPopover = useRetainedValue(linkPopover, linkPopoverPresence.mounted);

  const ephemeralPfPresence = useAnimatedPresence(
    Boolean(ephemeralPfOpen && ephemeralForwards.length > 0),
    {
      exitMs: 130,
      reduceMotion: settings.appearance.reduceMotion,
    },
  );

  const inlineSftpPresence = useAnimatedPresence(
    Boolean(inlineSftpOpen && sessionInfo?.kind === 'ssh' && sessionInfo?.hostId),
    { exitMs: 160, reduceMotion: settings.appearance.reduceMotion },
  );
  const tmuxDrawerPresence = useAnimatedPresence(
    Boolean(tmuxDrawerOpen && (sessionInfo?.hostId || pendingTmuxRestore?.hostId)),
    { exitMs: 160, reduceMotion: settings.appearance.reduceMotion },
  );
  const timelinePresence = useAnimatedPresence(timelineOpen, {
    exitMs: 160,
    reduceMotion: settings.appearance.reduceMotion,
  });
  const logsDrawerPresence = useAnimatedPresence(
    Boolean(sessionInfo?.kind === 'ssh' && logsOpen),
    { exitMs: 160, reduceMotion: settings.appearance.reduceMotion },
  );

  const compiledHighlightRules = useMemo(
    () => compileHighlightRules(settings.highlight, sessionInfo?.hostId),
    [settings.highlight, sessionInfo?.hostId],
  );
  const highlightRulesRef = useRef(compiledHighlightRules);
  highlightRulesRef.current = compiledHighlightRules;

  const blockLinesRef = useRef<Map<string, { start: number; end?: number }>>(new Map());
  const oscCommandSpansRef = useRef<
    Array<{
      blockId?: string;
      command?: string;
      exitCode?: number | null;
      startMarker: IMarker;
      endMarker?: IMarker;
      isFallback?: boolean;
      createdAt: number;
    }>
  >([]);
  const pendingOscCommandRef = useRef<string>('');
  const fallbackEnterMarkersRef = useRef<IMarker[]>([]);
  const blockSpanMapRef = useRef<
    Map<
      string,
      {
        blockId?: string;
        command?: string;
        exitCode?: number | null;
        startMarker: IMarker;
        endMarker?: IMarker;
        isFallback?: boolean;
        createdAt: number;
      }
    >
  >(new Map());
  const recomputeStickyRef = useRef<() => void>(() => {});

  useEffect(() => {
    if (!timelineOpen || isPendingTmuxPlaceholder) return;
    let cancelled = false;
    void getCommandBlocks(sessionId)
      .then((list) => {
        if (!cancelled) setHydratedBlocks(list);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [timelineOpen, sessionId, commandBlocks.length, isPendingTmuxPlaceholder]);

  const effectiveBlocks =
    commandBlocks.length >= (hydratedBlocks?.length ?? 0)
      ? commandBlocks
      : (hydratedBlocks ?? commandBlocks);

  // v0.3 M3 + v0.4.x: Failed command bar, Command Lens card, drawer filter/fold/diff, Save-as-Snippet guard
  const [dismissedFailedBlockId, setDismissedFailedBlockId] = useState<string | null>(null);
  const [dismissedLensBlockId, setDismissedLensBlockId] = useState<string | null>(null);
  const [drawerFilterMode, setDrawerFilterMode] = useState<'all' | 'lens' | 'failed'>('all');
  const [drawerSearch, setDrawerSearch] = useState('');
  const [previewedBlockIds, setPreviewedBlockIds] = useState<Record<string, boolean>>({});
  const [expandedFullBlockIds, setExpandedFullBlockIds] = useState<Record<string, boolean>>({});
  const [compareMode, setCompareMode] = useState(false);
  const [compareBlockIds, setCompareBlockIds] = useState<string[]>([]);
  const [lensCardBlockId, setLensCardBlockId] = useState<string | null>(null);
  const [lensCardDetail, setLensCardDetail] = useState<CommandBlockDetail | null>(null);
  const [lensCardLoading, setLensCardLoading] = useState(false);
  const lensCardPresence = useAnimatedPresence(Boolean(lensCardBlockId), {
    exitMs: 160,
    reduceMotion: settings.appearance.reduceMotion,
  });
  const retainedLensCardBlockId = useRetainedValue(lensCardBlockId, lensCardPresence.mounted);
  const retainedLensCardDetail = useRetainedValue(lensCardDetail, lensCardPresence.mounted);
  const lensReqSeqRef = useRef(0);
  const blockDetailCacheRef = useRef<Map<string, CommandBlockDetail>>(new Map());
  const [resolvedBlockOutputs, setResolvedBlockOutputs] = useState<
    Record<string, { text: string; evicted: boolean; exact: boolean; truncated: boolean }>
  >({});
  const [saveSnippetDraft, setSaveSnippetDraft] = useState<{
    label: string;
    script: string;
    secretRules: string[];
    checking: boolean;
    saving: boolean;
  } | null>(null);

  useEffect(() => {
    lensReqSeqRef.current += 1;
    blockDetailCacheRef.current.clear();
    setResolvedBlockOutputs({});
    setLensCardBlockId(null);
    setLensCardDetail(null);
    setLensCardLoading(false);
    setDismissedLensBlockId(null);
  }, [sessionId]);

  useEffect(() => {
    if (timelineOpen || logsOpen || inlineSftpOpen) {
      lensReqSeqRef.current += 1;
      setLensCardBlockId(null);
      setLensCardDetail(null);
      setLensCardLoading(false);
    }
  }, [timelineOpen, logsOpen, inlineSftpOpen]);

  const latestCompletedFailedBlock = useMemo(() => {
    if (sessionInfo?.privateMode || effectiveBlocks.length === 0) return null;
    const latest = effectiveBlocks[effectiveBlocks.length - 1];
    if (
      !latest ||
      latest.exitCode === null ||
      latest.exitCode === 0 ||
      latest.secretFiltered ||
      !latest.command.trim() ||
      dismissedFailedBlockId === latest.id
    ) {
      return null;
    }
    return latest;
  }, [effectiveBlocks, sessionInfo?.privateMode, dismissedFailedBlockId]);

  const latestCompletedLensBlock = useMemo(() => {
    if (effectiveBlocks.length === 0) return null;
    const latest = effectiveBlocks[effectiveBlocks.length - 1];
    if (
      !latest ||
      latest.exitCode !== 0 ||
      latest.secretFiltered ||
      latest.outputTruncated ||
      latest.altScreen ||
      !latest.lensKind ||
      dismissedLensBlockId === latest.id
    ) {
      return null;
    }
    return latest;
  }, [effectiveBlocks, dismissedLensBlockId]);

  const failedBlocksCount = useMemo(
    () =>
      effectiveBlocks.filter((b) => b.exitCode !== null && b.exitCode !== 0).length,
    [effectiveBlocks],
  );

  const lensBlocksCount = useMemo(
    () => effectiveBlocks.filter((b) => Boolean(b.lensKind)).length,
    [effectiveBlocks],
  );

  const filteredDrawerBlocks = useMemo(() => {
    const q = drawerSearch.trim().toLowerCase();
    return [...effectiveBlocks].reverse().filter((blk) => {
      if (drawerFilterMode === 'failed' && (blk.exitCode === null || blk.exitCode === 0)) {
        return false;
      }
      if (drawerFilterMode === 'lens' && !blk.lensKind) {
        return false;
      }
      if (!q) return true;
      return (
        blk.command.toLowerCase().includes(q) ||
        (blk.cwd?.toLowerCase().includes(q) ?? false) ||
        (blk.lensKind ? getLensDisplayTitle(blk.lensKind).toLowerCase().includes(q) : false)
      );
    });
  }, [effectiveBlocks, drawerFilterMode, drawerSearch]);

  const [searchQuery, setSearchQuery] = useState('');
  const [searchRegex, setSearchRegex] = useState(false);
  const [searchCase, setSearchCase] = useState(false);
  const [searchWholeWord, setSearchWholeWord] = useState(false);
  const [searchResults, setSearchResults] = useState<{ index: number; count: number } | null>(null);
  const [scrolledUp, setScrolledUp] = useState(false);
  const [stickyBlock, setStickyBlock] = useState<StickyCommandMatch | null>(null);
  const [hasNewOutput, setHasNewOutput] = useState(false);
  const [bellFlash, setBellFlash] = useState(false);
  const [termCtxMenu, setTermCtxMenu] = useState<{
    x: number;
    y: number;
    hasSelection: boolean;
  } | null>(null);
  const termCtxMenuPresence = useAnimatedPresence(Boolean(termCtxMenu), {
    exitMs: 110,
    reduceMotion: settings.appearance.reduceMotion,
  });
  const retainedTermCtxMenu = useRetainedValue(termCtxMenu, termCtxMenuPresence.mounted);
  const [connectElapsedSec, setConnectElapsedSec] = useState(0);
  const [tabDropPlacement, setTabDropPlacement] = useState<SplitDropPlacement | null>(null);
  const [paneDragGhost, setPaneDragGhost] = useState<{
    x: number;
    y: number;
    overTabbar: boolean;
  } | null>(null);

  const paneDragCallbacksRef = useRef({
    onDetachPaneToTab,
    onMovePaneInSplit,
    onPaneDragHover,
  });
  paneDragCallbacksRef.current = {
    onDetachPaneToTab,
    onMovePaneInSplit,
    onPaneDragHover,
  };

  const startPaneHeaderDrag = useCallback(
    (e: React.PointerEvent<HTMLDivElement>) => {
      if (!isSplitPane || isPip || !tabId || e.button !== 0) return;
      const target = e.target as HTMLElement | null;
      if (target?.closest('button, input')) return;

      const startX = e.clientX;
      const startY = e.clientY;
      let active = false;
      let lastHoverKey = '';
      let lastHit: ReturnType<typeof hitTestPaneDragTarget> = { kind: 'none' };

      const cleanup = () => {
        window.removeEventListener('pointermove', onMove, true);
        window.removeEventListener('pointerup', onUp, true);
        window.removeEventListener('pointercancel', onCancel, true);
        window.removeEventListener('keydown', onKeyDown, true);
        window.removeEventListener('blur', onCancel);
        document.body.style.userSelect = '';
        document.body.classList.remove('is-flip-dragging');
        setPaneDragGhost(null);
        paneDragCallbacksRef.current.onPaneDragHover?.(null);
      };

      const onMove = (ev: PointerEvent) => {
        if (!active) {
          if (Math.hypot(ev.clientX - startX, ev.clientY - startY) < 6) return;
          active = true;
          document.body.style.userSelect = 'none';
          document.body.classList.add('is-flip-dragging');
          window.getSelection()?.removeAllRanges();
        }
        const hit = hitTestPaneDragTarget(ev.clientX, ev.clientY, tabId, paneId);
        lastHit = hit;
        setPaneDragGhost({
          x: ev.clientX,
          y: ev.clientY,
          overTabbar: hit.kind === 'tabbar',
        });
        const nextKey = hit.kind === 'pane' ? `${hit.targetPaneId}|${hit.placement}` : '';
        if (nextKey !== lastHoverKey) {
          lastHoverKey = nextKey;
          paneDragCallbacksRef.current.onPaneDragHover?.(
            hit.kind === 'pane'
              ? { targetTabId: tabId, targetPaneId: hit.targetPaneId, placement: hit.placement }
              : null,
          );
        }
      };

      const onUp = (ev: PointerEvent) => {
        if (!active) {
          cleanup();
          return;
        }
        const finalHit = hitTestPaneDragTarget(ev.clientX, ev.clientY, tabId, paneId);
        const resolved = finalHit.kind !== 'none' ? finalHit : lastHit;
        cleanup();
        if (resolved.kind === 'tabbar') {
          paneDragCallbacksRef.current.onDetachPaneToTab?.();
        } else if (resolved.kind === 'pane') {
          paneDragCallbacksRef.current.onMovePaneInSplit?.(
            paneId,
            resolved.targetPaneId,
            resolved.placement,
          );
        }
      };

      const onCancel = () => {
        cleanup();
      };

      const onKeyDown = (ev: KeyboardEvent) => {
        if (ev.key === 'Escape') {
          ev.preventDefault();
          cleanup();
        }
      };

      window.addEventListener('pointermove', onMove, true);
      window.addEventListener('pointerup', onUp, true);
      window.addEventListener('pointercancel', onCancel, true);
      window.addEventListener('keydown', onKeyDown, true);
      window.addEventListener('blur', onCancel);
    },
    [isSplitPane, isPip, tabId, paneId],
  );

  useEffect(() => {
    if (!draggingTabId) {
      setTabDropPlacement(null);
    }
  }, [draggingTabId]);

  const scrolledUpRef = useRef(false);
  const commandBlocksRef = useRef(commandBlocks);
  commandBlocksRef.current = commandBlocks;
  const ligaturesAddonRef = useRef<{ dispose: () => void } | null>(null);
  const imageAddonRef = useRef<{ dispose: () => void } | null>(null);
  const lastSentDimsRef = useRef<{ cols: number; rows: number }>({ cols: 0, rows: 0 });
  const receivedBytesRef = useRef(0);
  const recentTextRef = useRef<RecentTextBuffer>(createRecentTextBuffer());
  const firstOutputFiredRef = useRef(false);
  const osc52BlockedNotifiedRef = useRef(false);
  const chunkListenersRef = useRef<Set<(text: string) => void>>(new Set());
  const themeRef = useRef(theme);
  themeRef.current = theme;

  const handlePasteFromClipboard = useCallback(async () => {
    const term = termRef.current;
    if (!term) return;
    let text = '';
    try {
      text = await clipboardReadText();
    } catch {
      try {
        text = await navigator.clipboard.readText();
      } catch {
        return;
      }
    }
    if (!text) return;

    const byteLength = new TextEncoder().encode(text).length;
    const hasNewline = text.includes('\n') || text.includes('\r');
    const threshold = settingsRef.current.terminal.pasteConfirmBytes;
    if (hasNewline || byteLength > threshold) {
      const lineCount = text.split(/\r?\n/).length;
      onRequestPasteRef.current({
        sessionId,
        text,
        byteLength,
        lineCount,
        bracketed: Boolean(term.modes?.bracketedPasteMode),
      });
    } else {
      term.paste(text);
    }
  }, [sessionId]);

  const detachWebglAddon = useCallback(() => {
    if (webglRef.current) {
      try {
        webglRef.current.dispose();
      } catch {
        // ignore dispose errors
      }
      webglRef.current = null;
    }
    if (rendererModeRef.current !== 'dom') {
      rendererModeRef.current = 'dom';
      setActiveRenderer('dom');
    }
  }, []);

  const attachWebglAddon = useCallback(
    (term: Terminal): boolean => {
      if (webglRef.current) {
        rendererModeRef.current = 'webgl';
        setActiveRenderer('webgl');
        return true;
      }
      try {
        const addon = new WebglAddon();
        addon.onContextLoss(() => {
          try {
            addon.dispose();
          } catch {
            // ignore
          }
          if (webglRef.current === addon) {
            webglRef.current = null;
          }
          rendererModeRef.current = 'dom';
          setActiveRenderer('dom');
          sharedWebglContextPool.notifyContextLost(sessionId);
        });
        term.loadAddon(addon);
        webglRef.current = addon;
        rendererModeRef.current = 'webgl';
        setActiveRenderer('webgl');
        return true;
      } catch {
        rendererModeRef.current = 'dom';
        setActiveRenderer('dom');
        return false;
      }
    },
    [sessionId],
  );

  useEffect(() => {
    if (isPendingTmuxPlaceholder) return;
    const host = containerRef.current;
    if (!host) return;

    let disposed = false;
    let unackedBytes = 0;
    let resizeRaf = 0;
    let resizeSendTimer: number | null = null;
    lastSentDimsRef.current = { cols: 0, rows: 0 };
    const decoder = new TextDecoder('utf-8', { fatal: false });
    receivedBytesRef.current = 0;
    resetRecentText(recentTextRef.current);
    firstOutputFiredRef.current = false;

    const curSettings = settingsRef.current;
    const term = new Terminal({
      fontFamily: curSettings.terminal.fontFamily,
      fontSize: curSettings.terminal.fontSize,
      lineHeight: curSettings.terminal.lineHeight,
      scrollback: curSettings.terminal.scrollback,
      cursorStyle: curSettings.terminal.cursorStyle,
      cursorBlink: curSettings.terminal.cursorBlink,
      macOptionIsMeta: curSettings.terminal.macOptionIsMeta,
      allowProposedApi: true,
      overviewRuler: { width: 8 },
      theme: buildXtermTheme(themeRef.current),
      linkHandler: {
        allowNonHttpProtocols: false,
        activate(ev, uri) {
          if (!(ev.metaKey || ev.ctrlKey)) return;
          const classified = classifyHttpUrl(uri, { isOsc8: true });
          if (!classified) return;
          openLinkPopoverRef.current(ev, classified);
        },
        hover(ev, uri) {
          if (!(ev.metaKey || ev.ctrlKey)) return;
          const classified = classifyHttpUrl(uri, { isOsc8: true });
          if (!classified) return;
          showLinkHoverRef.current(ev, classified);
        },
        leave() {
          hideLinkHoverRef.current();
        },
      },
    });

    const fitAddon = new FitAddon();
    const searchAddon = new SearchAddon();
    term.loadAddon(fitAddon);
    term.loadAddon(searchAddon);
    term.open(host);

    const searchResDisposable = searchAddon.onDidChangeResults((ev) => {
      if (!disposed) {
        setSearchResults({ index: ev.resultIndex, count: ev.resultCount });
      }
    });

    let bellTimer: number | null = null;
    const bellDisposable = term.onBell(() => {
      if (disposed) return;
      onBellRef.current?.(sessionId);
      if (settingsRef.current.terminal.bell !== false || isTabActiveRef.current) {
        setBellFlash(true);
        if (bellTimer !== null) window.clearTimeout(bellTimer);
        bellTimer = window.setTimeout(() => setBellFlash(false), 240);
      }
    });

    const blockSpanMap = blockSpanMapRef.current;
    const refreshLiveStickyBlock = () => {
      if (disposed) return;
      const buf = term.buffer.active;
      // Sync live xterm IMarker lines (which automatically track scrollback shifts)
      for (const [blkId, span] of blockSpanMap.entries()) {
        if (!span.startMarker.isDisposed && span.startMarker.line >= 0) {
          const endLine =
            span.endMarker && !span.endMarker.isDisposed && span.endMarker.line >= 0
              ? span.endMarker.line
              : undefined;
          blockLinesRef.current.set(blkId, { start: span.startMarker.line, end: endLine });
        }
      }
      if (settingsRef.current.terminal.stickyCommandHeader !== false) {
        const liveSpans: LiveOscCommandSpan[] = [];
        for (const sp of oscCommandSpansRef.current) {
          if (sp.startMarker.isDisposed || sp.startMarker.line < 0) continue;
          const endLine =
            sp.endMarker && !sp.endMarker.isDisposed && sp.endMarker.line >= 0
              ? sp.endMarker.line
              : undefined;
          liveSpans.push({
            blockId: sp.blockId,
            command: sp.command,
            exitCode: sp.exitCode,
            startLine: sp.startMarker.line,
            endLine,
          });
        }
        const nextSticky = findStickyCommandBlock(
          commandBlocksRef.current,
          blockLinesRef.current,
          buf.viewportY,
          buf.type !== 'normal',
          buf.length,
          liveSpans,
          sessionId,
        );
        setStickyBlock((prev) =>
          prev?.block.id === nextSticky?.block.id &&
          prev?.startLine === nextSticky?.startLine &&
          prev?.block.exitCode === nextSticky?.block.exitCode &&
          prev?.block.durationMs === nextSticky?.block.durationMs
            ? prev
            : nextSticky,
        );
      } else {
        setStickyBlock((prev) => (prev ? null : prev));
      }
    };
    recomputeStickyRef.current = refreshLiveStickyBlock;

    const updateScrollState = () => {
      if (disposed) return;
      const buf = term.buffer.active;
      if (buf.viewportY !== buf.baseY) {
        dismissGhostRef.current();
      }
      if (!suppressScrollJumpResetRef.current) {
        activePromptJumpLineRef.current = null;
      }
      const isUp = buf.type === 'normal' && buf.baseY - buf.viewportY >= 2;
      if (scrolledUpRef.current !== isUp) {
        scrolledUpRef.current = isUp;
        setScrolledUp(isUp);
        if (!isUp) setHasNewOutput(false);
      }
      refreshLiveStickyBlock();
    };
    const scrollDisposable = term.onScroll(updateScrollState);
    let writeStickyRaf = 0;
    const writeParsedDisposable =
      typeof term.onWriteParsed === 'function'
        ? term.onWriteParsed(() => {
            if (disposed || writeStickyRaf) return;
            writeStickyRaf = requestAnimationFrame(() => {
              writeStickyRaf = 0;
              refreshLiveStickyBlock();
            });
          })
        : { dispose: () => {} };

    const recordPromptMarker = () => {
      if (term.buffer.active.type !== 'normal') return;
      const buf = term.buffer.active;
      const absLine = buf.baseY + buf.cursorY;
      // Prune disposed / evicted markers
      const live = promptMarkersRef.current.filter((m) => !m.isDisposed && m.line >= 0);
      if (live.length > 0 && live[live.length - 1].line === absLine) {
        promptMarkersRef.current = live;
        return;
      }
      const marker = term.registerMarker(0);
      if (marker && !marker.isDisposed && marker.line >= 0) {
        live.push(marker);
        while (live.length > 500) {
          const removed = live.shift();
          removed?.dispose();
        }
      }
      promptMarkersRef.current = live;
    };

    const jumpPromptBlock = (direction: 'prev' | 'next', fallback: 'edge' | 'half-page') => {
      const buf = term.buffer.active;
      if (buf.type !== 'normal') return;
      const live = promptMarkersRef.current.filter((m) => !m.isDisposed && m.line >= 0);
      promptMarkersRef.current = live;
      const promptLines = live.map((m) => m.line);
      const res = findNextPromptJumpTarget({
        promptLines,
        currentViewportY: buf.viewportY,
        baseY: buf.baseY,
        cursorAbsLine: buf.baseY + buf.cursorY,
        activePromptLine: activePromptJumpLineRef.current,
        direction,
      });

      if (res.kind === 'fallback') {
        activePromptJumpLineRef.current = null;
        if (fallback === 'edge') {
          if (direction === 'prev') {
            term.scrollToTop();
          } else {
            term.scrollToBottom();
          }
        } else {
          const half = Math.max(1, Math.floor(term.rows / 2));
          term.scrollLines(direction === 'prev' ? -half : half);
        }
        return;
      }

      if (res.kind === 'bottom') {
        activePromptJumpLineRef.current = null;
        term.scrollToBottom();
        setPromptJumpFlash(null);
        return;
      }

      activePromptJumpLineRef.current = res.targetLine;
      suppressScrollJumpResetRef.current = true;
      term.scrollToLine(res.scrollLine);
      queueMicrotask(() => {
        suppressScrollJumpResetRef.current = false;
      });

      const grid = measureCursorGrid();
      const rowInViewport = res.targetLine - term.buffer.active.viewportY;
      if (grid && rowInViewport >= 0 && rowInViewport < term.rows) {
        const nextId = ++promptJumpSeqRef.current;
        setPromptJumpFlash({
          id: nextId,
          left: grid.originX,
          top: grid.originY + rowInViewport * grid.cellH,
          width: grid.screenWidth,
          height: grid.cellH,
          badge: `${direction === 'prev' ? '↑' : '↓'} ${res.index + 1}/${res.total}`,
        });
        if (promptJumpTimerRef.current !== null) {
          window.clearTimeout(promptJumpTimerRef.current);
        }
        promptJumpTimerRef.current = window.setTimeout(() => {
          setPromptJumpFlash((cur) => (cur?.id === nextId ? null : cur));
          promptJumpTimerRef.current = null;
        }, 950);
      }
    };

    termRef.current = term;
    fitRef.current = fitAddon;
    searchRef.current = searchAddon;

    const unregisterWebgl = sharedWebglContextPool.register({
      id: sessionId,
      isVisible: () =>
        !disposed &&
        isTabActiveRef.current &&
        settingsRef.current.terminal.renderer === 'webgl',
      attach: () => {
        if (disposed || !termRef.current) return false;
        return attachWebglAddon(termRef.current);
      },
      detach: () => {
        detachWebglAddon();
      },
    });
    if (curSettings.terminal.renderer === 'webgl' && isTabActiveRef.current) {
      sharedWebglContextPool.markVisible(sessionId);
    } else {
      detachWebglAddon();
    }

    const osc52Disposable = term.parser.registerOscHandler(52, (data: string) => {
      const semi = data.indexOf(';');
      if (semi < 0) return true;
      const payload = data.slice(semi + 1).trim();
      // Strictly reject clipboard read queries ('?') so remote hosts can never read local clipboard (§7.6)
      if (!payload || payload === '?') return true;
      if (!settingsRef.current.terminal.osc52Clipboard) {
        if (!osc52BlockedNotifiedRef.current) {
          osc52BlockedNotifiedRef.current = true;
          onNotifyRef.current?.(tRef.current('osc52.blockedHint'), 'info');
        }
        return true;
      }
      // Cap OSC 52 clipboard writes at ~1 MiB decoded
      if (payload.length > 1_400_000) return true;
      try {
        const clean = payload.replace(/\s+/g, '');
        const bin = atob(clean);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i += 1) {
          bytes[i] = bin.charCodeAt(i);
        }
        const decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
        // Never log clipboard contents (§7.6)
        void clipboardWriteText(decoded).then(() => {
          onNotifyRef.current?.(`${tRef.current('osc52.copied')} (${decoded.length})`, 'ok');
        });
      } catch {
        // Ignore malformed base64 OSC 52 payloads
      }
      return true;
    });

    const osc1337Disposable = term.parser.registerOscHandler(1337, (data: string) => {
      const cmd = decodeOsc1337FlipCommand(data);
      if (cmd !== null) {
        pendingOscCommandRef.current = cmd;
      }
      // Return false so `@xterm/addon-image` still receives `1337;File=...` sequences.
      return false;
    });

    const osc133Disposable = term.parser.registerOscHandler(133, (data: string) => {
      const trimmedData = data.trim();
      const code = trimmedData.charAt(0);
      if (code === 'A') {
        isCommandExecutingRef.current = false;
        oscPromptAnchorRef.current = null;
        dismissAutocomplete();
        invalidatePathTabRef.current();
        recordPromptMarker();
      } else if (code === 'B') {
        const buf = term.buffer.active;
        oscPromptAnchorRef.current = { absLine: buf.baseY + buf.cursorY, col: buf.cursorX };
        isCommandExecutingRef.current = false;
        recordPromptMarker();
      } else if (code === 'C') {
        isCommandExecutingRef.current = true;
        dismissAutocomplete();
        invalidatePathTabRef.current();
        const cmdText = pendingOscCommandRef.current;
        pendingOscCommandRef.current = '';
        if (term.buffer.active.type === 'normal') {
          const buf = term.buffer.active;
          const curLine = buf.baseY + buf.cursorY;
          const anchorLine = oscPromptAnchorRef.current?.absLine;
          const offset =
            anchorLine !== undefined && anchorLine <= curLine
              ? Math.max(-8, anchorLine - curLine)
              : curLine > 0
                ? -1
                : 0;
          const startMarker = term.registerMarker(offset) ?? term.registerMarker(0);
          if (startMarker && !startMarker.isDisposed && startMarker.line >= 0) {
            // If `CommandStarted` (or even `CommandFinished` for fast commands like `ll`) arrived
            // before xterm parsed `133;C` and bound a fallback Enter marker, upgrade that newest
            // fallback span in place and reset any stale endMarker so `133;D` pins the true bottom.
            const latestBlk = commandBlocksRef.current[commandBlocksRef.current.length - 1];
            const latestSpan = latestBlk ? blockSpanMapRef.current.get(latestBlk.id) : undefined;
            if (
              latestBlk &&
              latestSpan &&
              latestSpan.isFallback &&
              Date.now() - latestSpan.createdAt < 3000
            ) {
              latestSpan.startMarker.dispose();
              latestSpan.endMarker?.dispose();
              latestSpan.startMarker = startMarker;
              latestSpan.endMarker = undefined;
              latestSpan.isFallback = false;
              if (cmdText) latestSpan.command = cmdText;
              oscCommandSpansRef.current.push(latestSpan);
            } else {
              oscCommandSpansRef.current.push({
                startMarker,
                command: cmdText || undefined,
                exitCode: null,
                createdAt: Date.now(),
              });
            }
            while (oscCommandSpansRef.current.length > 500) {
              const old = oscCommandSpansRef.current.shift();
              old?.startMarker.dispose();
              old?.endMarker?.dispose();
            }
          }
          // Prefer exact OSC 133;C marker over Enter fallback
          while (fallbackEnterMarkersRef.current.length > 0) {
            fallbackEnterMarkersRef.current.shift()?.dispose();
          }
          refreshLiveStickyBlock();
        }
      } else if (code === 'D') {
        isCommandExecutingRef.current = false;
        oscPromptAnchorRef.current = null;
        dismissAutocomplete();
        invalidatePathTabRef.current();
        const parts = trimmedData.split(';');
        const parsedExit =
          parts.length >= 2 && /^-?\d+$/.test(parts[1].trim()) ? Number(parts[1].trim()) : 0;
        if (term.buffer.active.type === 'normal') {
          for (let i = oscCommandSpansRef.current.length - 1; i >= 0; i -= 1) {
            const span = oscCommandSpansRef.current[i];
            if (!span.endMarker) {
              const endMarker = term.registerMarker(0);
              if (endMarker && !endMarker.isDisposed && endMarker.line >= 0) {
                span.endMarker = endMarker;
              }
              span.exitCode = parsedExit;
              break;
            }
          }
          refreshLiveStickyBlock();
        }
      }
      return false;
    });

    const linkDisposable = term.registerLinkProvider({
      provideLinks(bufferLineNumber, callback) {
        const snap = extractLogicalLineWithCoords(term.buffer.active, bufferLineNumber);
        if (!snap || !snap.text) {
          callback(undefined);
          return;
        }
        const parsedLinks = parseLogicalLineLinks(snap.text);
        if (parsedLinks.length === 0) {
          callback(undefined);
          return;
        }
        const links: ILink[] = [];
        for (const item of parsedLinks) {
          const range = logicalSpanToBufferRange(snap.coords, item.startIndex, item.endIndex);
          if (!range) continue;
          if (range.start.y > bufferLineNumber || range.end.y < bufferLineNumber) {
            continue;
          }
          links.push({
            range,
            text: item.rawText,
            hover(ev) {
              if (ev.metaKey || ev.ctrlKey) {
                showLinkHoverRef.current(ev, item);
              }
            },
            leave() {
              hideLinkHoverRef.current();
            },
            activate(ev) {
              if (ev.metaKey || ev.ctrlKey) {
                openLinkPopoverRef.current(ev, item);
              }
            },
          });
        }
        callback(links.length > 0 ? links : undefined);
      },
    });

    term.attachCustomKeyEventHandler((ev: KeyboardEvent) => {
      // Path Tab Completion Popup keyboard handling (bound strictly to logical `pathAcStateRef.current`)
      const activePathAc = pathAcStateRef.current;
      if (activePathAc) {
        if (ev.isComposing || ev.keyCode === 229) {
          invalidatePathTabRef.current();
          return true;
        }
        if (ev.type === 'keypress') {
          return false;
        }
        if (ev.type === 'keydown') {
          const filtered = filterPathPopupEntries(
            activePathAc.baseEntries,
            activePathAc.snapshot.rawBasePrefix,
            activePathAc.filterInput,
          );
          if (
            ev.key === 'ArrowDown' ||
            (ev.key === 'Tab' && !ev.shiftKey && !ev.metaKey && !ev.ctrlKey && !ev.altKey) ||
            (ev.ctrlKey && !ev.metaKey && !ev.altKey && ev.key.toLowerCase() === 'n')
          ) {
            ev.preventDefault();
            if (filtered.length > 0) {
              const nextIdx = (activePathAc.selectedIndex + 1) % filtered.length;
              const next = { ...activePathAc, selectedIndex: nextIdx };
              pathAcStateRef.current = next;
              setPathAcState(next);
            }
            return false;
          }
          if (
            ev.key === 'ArrowUp' ||
            (ev.key === 'Tab' && ev.shiftKey && !ev.metaKey && !ev.ctrlKey && !ev.altKey) ||
            (ev.ctrlKey && !ev.metaKey && !ev.altKey && ev.key.toLowerCase() === 'p')
          ) {
            ev.preventDefault();
            if (filtered.length > 0) {
              const nextIdx = (activePathAc.selectedIndex - 1 + filtered.length) % filtered.length;
              const next = { ...activePathAc, selectedIndex: nextIdx };
              pathAcStateRef.current = next;
              setPathAcState(next);
            }
            return false;
          }
          if (ev.key === 'Enter') {
            ev.preventDefault();
            const picked = filtered[activePathAc.selectedIndex] ?? filtered[0];
            if (picked) {
              acceptPathCompletionRef.current(picked);
            } else {
              invalidatePathTabRef.current();
            }
            return false;
          }
          if (ev.key === 'Escape') {
            ev.preventDefault();
            invalidatePathTabRef.current();
            return false;
          }
          if (ev.key === 'Backspace' && !ev.metaKey && !ev.ctrlKey && !ev.altKey) {
            if (activePathAc.filterInput.length === 0) {
              invalidatePathTabRef.current();
              return true;
            }
            ev.preventDefault();
            const nextFilter = activePathAc.filterInput.slice(0, -1);
            const next = { ...activePathAc, filterInput: nextFilter, selectedIndex: 0 };
            pathAcStateRef.current = next;
            setPathAcState(next);
            return false;
          }
          if (
            !ev.ctrlKey &&
            !ev.metaKey &&
            !ev.altKey &&
            ev.key.length === 1
          ) {
            ev.preventDefault();
            const nextFilter = activePathAc.filterInput + ev.key;
            const next = { ...activePathAc, filterInput: nextFilter, selectedIndex: 0 };
            pathAcStateRef.current = next;
            setPathAcState(next);
            return false;
          }
          // Ignore pure modifier keys while popup stays open
          if (ev.key === 'Shift' || ev.key === 'Control' || ev.key === 'Alt' || ev.key === 'Meta') {
            return true;
          }
          // Any other navigation/control key dismisses the popup and passes through
          invalidatePathTabRef.current();
        }
      }

      // Manual Ctrl+Space trigger for Command Autocomplete popup
      if (ev.type === 'keydown' && ev.ctrlKey && !ev.metaKey && !ev.altKey && ev.code === 'Space') {
        ev.preventDefault();
        invalidatePathTabRef.current();
        dismissGhostRef.current();
        acSuppressedRef.current = false;
        scheduleAutocompleteRefresh(true, 0);
        return false;
      }

      // Keyboard navigation when manual Ctrl+Space Command Autocomplete popup is open
      // Unified with PathCompletionPopup: Enter & Tab accept the highlighted item (never execute!)
      const activeAc = acStateRef.current;
      if (ev.type === 'keydown' && activeAc && activeAc.items.length > 0) {
        if (ev.isComposing || ev.keyCode === 229) {
          dismissAutocomplete();
          return true;
        }
        if (ev.key === 'ArrowDown' || (ev.ctrlKey && ev.key.toLowerCase() === 'n')) {
          ev.preventDefault();
          const nextIdx = (activeAc.selectedIndex + 1) % activeAc.items.length;
          const next = { ...activeAc, selectedIndex: nextIdx };
          acStateRef.current = next;
          setAcState(next);
          return false;
        }
        if (ev.key === 'ArrowUp' || (ev.ctrlKey && ev.key.toLowerCase() === 'p')) {
          ev.preventDefault();
          const nextIdx =
            (activeAc.selectedIndex - 1 + activeAc.items.length) % activeAc.items.length;
          const next = { ...activeAc, selectedIndex: nextIdx };
          acStateRef.current = next;
          setAcState(next);
          return false;
        }
        if (
          (ev.key === 'Enter' || ev.key === 'Tab') &&
          !ev.shiftKey &&
          !ev.metaKey &&
          !ev.ctrlKey &&
          !ev.altKey
        ) {
          ev.preventDefault();
          const picked = activeAc.items[activeAc.selectedIndex] ?? activeAc.items[0];
          if (picked) {
            acceptAutocomplete(picked);
          } else {
            dismissAutocomplete();
          }
          return false;
        }
        if (ev.key === 'Escape') {
          ev.preventDefault();
          acSuppressedRef.current = true;
          dismissAutocomplete();
          return false;
        }
        if (
          ev.key === 'ArrowLeft' ||
          ev.key === 'ArrowRight' ||
          ev.key === 'Home' ||
          ev.key === 'End'
        ) {
          dismissAutocomplete();
          return true;
        }
      }

      // Non-intrusive Inline Ghost Text keyboard handling:
      // - ArrowRight (at EOL): accept full ghost suggestion
      // - Alt+ArrowRight (at EOL): accept next word / path segment
      // - NEVER hijacks Enter, ArrowUp/Down, Tab, or Escape!
      const activeGhost = ghostStateRef.current;
      if (activeGhost) {
        if (ev.isComposing || ev.keyCode === 229) {
          dismissGhostRef.current();
          return true;
        }
        if (ev.type === 'keydown') {
          if (
            ev.key === 'ArrowRight' &&
            !ev.metaKey &&
            !ev.ctrlKey &&
            !ev.shiftKey
          ) {
            const buf = term.buffer.active;
            const lineObj = buf.getLine(buf.baseY + buf.cursorY);
            const atEol =
              buf.type === 'normal' &&
              buf.viewportY === buf.baseY &&
              lineObj !== undefined &&
              lineObj.translateToString(false).slice(buf.cursorX).trim().length === 0;
            if (atEol) {
              if (!ev.altKey) {
                ev.preventDefault();
                acceptGhostTextRef.current(activeGhost.insertText, null);
                return false;
              }
              const seg = extractNextGhostSegment(activeGhost.insertText);
              if (seg) {
                ev.preventDefault();
                const rem = activeGhost.insertText.slice(seg.length);
                acceptGhostTextRef.current(seg, rem || null);
                return false;
              }
            }
            dismissGhostRef.current();
            if (!ev.altKey) {
              return true;
            }
          }
          if (ev.key === 'Escape') {
            acSuppressedRef.current = true;
            dismissGhostRef.current();
            // Always pass Escape through so vi-mode / TUI apps are never blocked
            return true;
          }
          if (
            ev.key === 'Enter' ||
            ev.key === 'ArrowUp' ||
            ev.key === 'ArrowDown' ||
            ev.key === 'ArrowLeft' ||
            ev.key === 'Home' ||
            ev.key === 'End'
          ) {
            dismissGhostRef.current();
            // Let Option/Cmd + Arrow* continue down to the context-aware macOS terminal keymap
            if (!ev.altKey && !ev.metaKey) {
              return true;
            }
          }
          if (ev.key === 'Tab' && !ev.shiftKey && !ev.metaKey && !ev.ctrlKey && !ev.altKey) {
            // Clear ghost and let Plain Tab path completion (or native shell Tab) run immediately
            dismissGhostRef.current();
          }
        }
      }

      // Plain Tab path completion pre-gates (v0.6.1 M1 / D1 / P1-01 / P2-02)
      if (
        ev.type === 'keydown' &&
        ev.key === 'Tab' &&
        !ev.shiftKey &&
        !ev.metaKey &&
        !ev.ctrlKey &&
        !ev.altKey &&
        !ev.isComposing &&
        ev.keyCode !== 229
      ) {
        const sInfo = sessionInfoRef.current;
        const canTryPathTab =
          settingsRef.current.terminal.tabPathCompletion === true &&
          resolveAutocompleteMode(settingsRef.current.terminal) !== 'off' &&
          !acStateRef.current &&
          !isBroadcastTargetRef.current &&
          term.buffer.active.type === 'normal' &&
          !isCommandExecutingRef.current &&
          !sInfo?.tmuxBinding &&
          sInfo?.state === 'running' &&
          (sInfo.kind === 'local' || sInfo.kind === 'ssh');

        if (canTryPathTab) {
          if (echoFlushedInputSeqRef.current < userInputSeqRef.current) {
            ev.preventDefault();
            triggerPathTabCompletionRef.current(true);
            return false;
          }
          const buf = term.buffer.active;
          const absLine = buf.baseY + buf.cursorY;
          const lineObj = buf.getLine(absLine);
          if (lineObj) {
            const fullLine = lineObj.translateToString(false);
            const anchor =
              oscPromptAnchorRef.current && oscPromptAnchorRef.current.absLine === absLine
                ? oscPromptAnchorRef.current.col
                : null;
            const parsed = parsePathTabContext({
              lineBeforeCursor: fullLine.slice(0, buf.cursorX),
              lineAfterCursor: fullLine.slice(buf.cursorX),
              oscPromptCol: anchor,
              cwd: cwdRef.current,
            });
            if (parsed) {
              ev.preventDefault();
              triggerPathTabCompletionRef.current(false);
              return false;
            }
          }
        }
        return true;
      }

      // Any other non-modifier keydown invalidates any in-flight async Tab path completion (P1-01)
      if (
        ev.type === 'keydown' &&
        ev.key !== 'Shift' &&
        ev.key !== 'Control' &&
        ev.key !== 'Alt' &&
        ev.key !== 'Meta'
      ) {
        invalidatePathTabRef.current();
      }

      // Let App-level Ctrl+Shift+ArrowDown (Park Pane) handle the event without sending `\x1b[1;6B` to the PTY.
      if (
        ev.type === 'keydown' &&
        ev.ctrlKey &&
        ev.shiftKey &&
        !ev.metaKey &&
        !ev.altKey &&
        ev.key === 'ArrowDown'
      ) {
        return false;
      }

      // Context-aware macOS natural line-editing & Command Block navigation (normal screen only;
      // alternate-screen TUIs like vim/less/htop/tmux and Control+Arrow* pass through unchanged).
      const termKeyAction = resolveTerminalKeyAction(ev, {
        bufferType: term.buffer.active.type === 'alternate' ? 'alternate' : 'normal',
        isCommandExecuting: isCommandExecutingRef.current,
        isTmuxAttached: Boolean(sessionInfoRef.current?.tmuxBinding),
      });
      if (termKeyAction) {
        ev.preventDefault();
        ev.stopPropagation();
        invalidatePathTabRef.current();
        if (termKeyAction.kind === 'send') {
          if (termKeyAction.clearGhost) {
            dismissGhostRef.current();
          }
          activePromptJumpLineRef.current = null;
          if (term.buffer.active.viewportY !== term.buffer.active.baseY) {
            term.scrollToBottom();
          }
          sendCompletionTextRef.current(termKeyAction.data);
        } else if (termKeyAction.kind === 'jump-prompt') {
          dismissAutocomplete();
          jumpPromptBlock(termKeyAction.direction, termKeyAction.fallback);
        }
        return false;
      }

      if (shouldPassShortcutToApp(ev, settingsRef.current.shortcuts)) {
        return false;
      }

      if (ev.metaKey && ev.type === 'keydown') {
        const lower = ev.key.toLowerCase();
        if (lower === 'c' && !ev.shiftKey && !ev.altKey) {
          if (term.hasSelection()) {
            const sel = term.getSelection();
            void clipboardWriteText(sel);
            term.clearSelection();
            ev.preventDefault();
            return false;
          }
          return true;
        }
        if (lower === 'v' && !ev.shiftKey && !ev.altKey) {
          ev.preventDefault();
          void handlePasteFromClipboard();
          return false;
        }
      }
      return true;
    });

    const dataDisposable = term.onData((data) => {
      userInputSeqRef.current += 1;
      activePromptJumpLineRef.current = null;
      invalidatePathTabRef.current();
      if (isBroadcastTargetRef.current && onBroadcastInputRef.current) {
        onBroadcastInputRef.current(data);
      } else {
        void sendTerminalInput(sessionId, data).catch((err) => {
          const code = (err as { code?: string })?.code;
          if (code === 'HOST_STRICT_READONLY_DENIED' || code === 'HOST_PROTECTED_DENIED') {
            const now = Date.now();
            if (now - lastProtectionToastAtRef.current > 2000) {
              lastProtectionToastAtRef.current = now;
              onNotifyRef.current?.(
                code === 'HOST_STRICT_READONLY_DENIED'
                  ? tRef.current('protect.blockedStrict')
                  : tRef.current('protect.blockedGuarded'),
                'warn',
              );
            }
          }
        });
      }

      if (
        (data.includes('\r') || data.includes('\n')) &&
        !isCommandExecutingRef.current &&
        term.buffer.active.type === 'normal'
      ) {
        const m = term.registerMarker(0);
        if (m && !m.isDisposed && m.line >= 0) {
          fallbackEnterMarkersRef.current.push(m);
          while (fallbackEnterMarkersRef.current.length > 64) {
            fallbackEnterMarkersRef.current.shift()?.dispose();
          }
        }
      }

      if (
        data.includes('\r') ||
        data.includes('\n') ||
        data.includes('\t') ||
        data.includes('\x03') ||
        data.includes('\x04') ||
        data.includes('\x15') ||
        data.includes('\x1b')
      ) {
        acSuppressedRef.current = false;
        lastUserInputAtRef.current = 0;
        dismissAutocomplete();
      } else if (
        acStateRef.current !== null ||
        resolveAutocompleteMode(settingsRef.current.terminal) === 'ghost'
      ) {
        acSuppressedRef.current = false;
        lastUserInputAtRef.current = Date.now();
        scheduleAutocompleteRefresh(false, 45);
      }
    });

    const binaryDisposable = term.onBinary((data) => {
      userInputSeqRef.current += 1;
      invalidatePathTabRef.current();
      const bytes = new Uint8Array(data.length);
      for (let i = 0; i < data.length; i += 1) {
        bytes[i] = data.charCodeAt(i) & 0xff;
      }
      if (isBroadcastTargetRef.current && onBroadcastInputRef.current) {
        onBroadcastInputRef.current(bytes);
      } else {
        void sendTerminalInput(sessionId, bytes).catch((err) => {
          const code = (err as { code?: string })?.code;
          if (code === 'HOST_STRICT_READONLY_DENIED' || code === 'HOST_PROTECTED_DENIED') {
            const now = Date.now();
            if (now - lastProtectionToastAtRef.current > 2000) {
              lastProtectionToastAtRef.current = now;
              onNotifyRef.current?.(
                code === 'HOST_STRICT_READONLY_DENIED'
                  ? tRef.current('protect.blockedStrict')
                  : tRef.current('protect.blockedGuarded'),
                'warn',
              );
            }
          }
        });
      }
    });

    const syncFit = (immediateSend = false) => {
      if (disposed || !host.offsetWidth || !host.offsetHeight) return;
      try {
        fitAddon.fit();
        const cols = term.cols;
        const rows = term.rows;
        if (cols !== lastSentDimsRef.current.cols || rows !== lastSentDimsRef.current.rows) {
          dismissGhostRef.current();
          publishTermDims(cols, rows);
          if (immediateSend) {
            if (resizeSendTimer !== null) {
              window.clearTimeout(resizeSendTimer);
              resizeSendTimer = null;
            }
            lastSentDimsRef.current = { cols, rows };
            void resizeSession(sessionId, cols, rows);
          } else {
            if (resizeSendTimer !== null) window.clearTimeout(resizeSendTimer);
            resizeSendTimer = window.setTimeout(() => {
              resizeSendTimer = null;
              if (disposed) return;
              const c = term.cols;
              const r = term.rows;
              if (c !== lastSentDimsRef.current.cols || r !== lastSentDimsRef.current.rows) {
                lastSentDimsRef.current = { cols: c, rows: r };
                void resizeSession(sessionId, c, r);
              }
            }, 45);
          }
        }
      } catch {
        // ignore transient layout errors
      }
    };

    const resizeObserver = new ResizeObserver(() => {
      if (resizeRaf) cancelAnimationFrame(resizeRaf);
      gridCacheRef.current = null;
      resizeRaf = requestAnimationFrame(() => syncFit(false));
    });
    resizeObserver.observe(host);

    // Fit synchronously BEFORE attaching the session stream so xterm never renders
    // initial shell/PROMPT_SP bytes at its default 80x24 size before the first layout pass.
    syncFit(true);
    requestAnimationFrame(() => syncFit(true));

    let ackFlushTimer: number | null = null;
    const scheduleAckFlush = () => {
      if (disposed || ackFlushTimer !== null || unackedBytes <= 0) return;
      ackFlushTimer = window.setTimeout(() => {
        ackFlushTimer = null;
        if (!disposed && unackedBytes > 0) {
          const toAck = unackedBytes;
          unackedBytes = 0;
          void ackTerminalOutput(sessionId, toAck);
        }
      }, 120);
    };

    let attachToken: number | null = null;
    void sessionAttach(sessionId, (chunk: Uint8Array) => {
      if (disposed || chunk.byteLength === 0) return;
      const len = chunk.byteLength;
      receivedBytesRef.current += len;

      const decoded = decoder.decode(chunk, { stream: true });
      if (decoded) {
        appendRecentText(recentTextRef.current, decoded);
        for (const listener of chunkListenersRef.current) {
          listener(decoded);
        }
      }

      if (!firstOutputFiredRef.current) {
        firstOutputFiredRef.current = true;
        onFirstOutputRef.current?.(sessionId);
      } else if (!isTabActiveRef.current) {
        onBackgroundOutputRef.current?.(sessionId);
      }

      const activeRules = highlightRulesRef.current;
      let normalizedText: string | null = null;
      if (decoded && len <= 65536 && decoded.includes('\x1b[7m')) {
        const fixed = normalizeStaleZshPromptSp(decoded, term.cols);
        if (fixed !== decoded) normalizedText = fixed;
      }

      // The chunk is already decoded (streaming decoder keeps split multi-byte sequences
      // across chunks), so hand xterm the string instead of re-decoding the raw bytes
      // in its JS UTF-8 decoder. An empty string (chunk was only a partial sequence) is
      // still written so the write callback (ack accounting) fires in order.
      let writePayload: string;
      if (activeRules.length > 0 && decoded && len <= 65536) {
        writePayload = applyAnsiHighlight(normalizedText ?? decoded, activeRules);
      } else {
        writePayload = normalizedText ?? decoded;
      }

      const seenInputSeq = userInputSeqRef.current;
      term.write(writePayload, () => {
        if (disposed) return;
        if (seenInputSeq > echoFlushedInputSeqRef.current) {
          echoFlushedInputSeqRef.current = seenInputSeq;
        }
        if (echoFlushWaitersRef.current.length > 0) {
          const waiters = echoFlushWaitersRef.current.splice(0);
          for (const fn of waiters) fn();
        }
        if (scrolledUpRef.current) {
          setHasNewOutput(true);
        }
        unackedBytes += len;
        if (unackedBytes >= ACK_BATCH_BYTES) {
          if (ackFlushTimer !== null) {
            window.clearTimeout(ackFlushTimer);
            ackFlushTimer = null;
          }
          const toAck = unackedBytes;
          unackedBytes = 0;
          void ackTerminalOutput(sessionId, toAck);
        } else {
          scheduleAckFlush();
        }
        // Re-evaluate inline ghost suggestion (or active Ctrl+Space popup) right after echo renders
        if (
          lastUserInputAtRef.current > 0 &&
          Date.now() - lastUserInputAtRef.current < 550 &&
          (acStateRef.current !== null ||
            resolveAutocompleteMode(settingsRef.current.terminal) === 'ghost')
        ) {
          scheduleAutocompleteRefreshOnFrame();
        }
      });
    })
      .then((res) => {
        attachToken = res.attachToken ?? null;
        if (disposed) {
          void sessionDetach(sessionId, attachToken);
          return;
        }
        if (res.snapshot.truncated) {
          setTruncatedBanner(true);
        }
      })
      .catch(() => {
        // Session may already be closed
      });

    onRegisterHandle?.(sessionId, {
      focus: () => term.focus(),
      fitAndRefresh: (restoreFocus = false) => {
        if (disposed) return;
        gridCacheRef.current = null;
        syncFit(true);
        try {
          term.refresh(0, Math.max(0, term.rows - 1));
        } catch {
          // ignore
        }
        if (restoreFocus && !searchOpenRef.current) {
          term.focus();
        }
      },
      pasteText: (text: string) => term.paste(text),
      clearBuffer: () => {
        term.clear();
        term.scrollToBottom();
        scrolledUpRef.current = false;
        setScrolledUp(false);
        setHasNewOutput(false);
        for (const m of promptMarkersRef.current) {
          m.dispose();
        }
        promptMarkersRef.current = [];
        activePromptJumpLineRef.current = null;
        setPromptJumpFlash(null);
      },
      getDimensions: () => ({ cols: term.cols, rows: term.rows }),
      getRendererMode: () => rendererModeRef.current,
      getLineText: (idx: number) =>
        term.buffer.active.getLine(idx)?.translateToString(true) ?? '',
      getLastBlockOutput: () => {
        const buf = term.buffer.active;
        const entries = Array.from(blockLinesRef.current.values());
        const last = entries[entries.length - 1];
        const totalLines = buf.baseY + buf.cursorY + 1;
        const start = last ? Math.max(0, last.start) : Math.max(0, totalLines - 60);
        const end = last?.end !== undefined ? Math.min(buf.length - 1, last.end) : Math.min(buf.length - 1, totalLines);
        const out: string[] = [];
        for (let i = start; i <= end; i += 1) {
          const line = buf.getLine(i)?.translateToString(true);
          if (line !== undefined) out.push(line);
        }
        return out.join('\n').trim();
      },
      getTotalReceivedBytes: () => receivedBytesRef.current,
      getRecentText: () => readRecentText(recentTextRef.current),
      getSelectedText: () => term.getSelection(),
      getSelectionWithRange: () => {
        const text = term.getSelection();
        const pos = term.getSelectionPosition();
        return {
          text,
          startLine: pos ? pos.start.y + 1 : undefined,
          endLine: pos ? pos.end.y + 1 : undefined,
        };
      },
      openBlockCard: (blockId: string) => {
        openLensCardRef.current(blockId);
      },
      subscribeRawChunk: (cb: (text: string) => void) => {
        chunkListenersRef.current.add(cb);
        return () => {
          chunkListenersRef.current.delete(cb);
        };
      },
    });

    return () => {
      disposed = true;
      onRegisterHandle?.(sessionId, null);
      terminalDimsStore.delete(sessionId);
      if (ackFlushTimer !== null) {
        window.clearTimeout(ackFlushTimer);
        ackFlushTimer = null;
      }
      if (resizeSendTimer !== null) window.clearTimeout(resizeSendTimer);
      if (bellTimer !== null) window.clearTimeout(bellTimer);
      if (promptJumpTimerRef.current !== null) {
        window.clearTimeout(promptJumpTimerRef.current);
        promptJumpTimerRef.current = null;
      }
      for (const m of promptMarkersRef.current) {
        m.dispose();
      }
      promptMarkersRef.current = [];
      for (const sp of oscCommandSpansRef.current) {
        sp.startMarker.dispose();
        sp.endMarker?.dispose();
      }
      oscCommandSpansRef.current = [];
      for (const m of fallbackEnterMarkersRef.current) {
        m.dispose();
      }
      fallbackEnterMarkersRef.current = [];
      blockSpanMap.clear();
      recomputeStickyRef.current = () => {};
      activePromptJumpLineRef.current = null;
      if (resizeRaf) cancelAnimationFrame(resizeRaf);
      if (writeStickyRaf) cancelAnimationFrame(writeStickyRaf);
      resizeObserver.disconnect();
      dismissAutocomplete();
      searchResDisposable.dispose();
      bellDisposable.dispose();
      scrollDisposable.dispose();
      writeParsedDisposable.dispose();
      osc52Disposable.dispose();
      osc1337Disposable.dispose();
      osc133Disposable.dispose();
      linkDisposable.dispose();
      dataDisposable.dispose();
      binaryDisposable.dispose();
      unregisterWebgl();
      try {
        ligaturesAddonRef.current?.dispose();
      } catch {
        // ignore
      }
      ligaturesAddonRef.current = null;
      try {
        imageAddonRef.current?.dispose();
      } catch {
        // ignore
      }
      imageAddonRef.current = null;
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
      searchRef.current = null;
      if (attachToken !== null) {
        void sessionDetach(sessionId, attachToken);
      }
    };
  }, [
    sessionId, isPendingTmuxPlaceholder, acceptAutocomplete, attachWebglAddon, detachWebglAddon,
    dismissAutocomplete, handlePasteFromClipboard, measureCursorGrid, onRegisterHandle,
    publishTermDims, scheduleAutocompleteRefresh, scheduleAutocompleteRefreshOnFrame,
  ]);

  useEffect(() => {
    const term = termRef.current;
    if (!term) return;
    term.options.fontFamily = settings.terminal.fontFamily;
    term.options.fontSize = settings.terminal.fontSize;
    term.options.lineHeight = settings.terminal.lineHeight;
    term.options.scrollback = settings.terminal.scrollback;
    term.options.cursorStyle = settings.terminal.cursorStyle;
    term.options.cursorBlink = settings.terminal.cursorBlink;
    term.options.macOptionIsMeta = settings.terminal.macOptionIsMeta;
    term.options.theme = buildXtermTheme(theme);

    if (fitRef.current && containerRef.current?.offsetWidth) {
      const raf = requestAnimationFrame(() => {
        try {
          fitRef.current?.fit();
          if (termRef.current) {
            publishTermDims(termRef.current.cols, termRef.current.rows);
            void resizeSession(sessionId, termRef.current.cols, termRef.current.rows);
          }
        } catch {
          // ignore
        }
      });
      return () => cancelAnimationFrame(raf);
    }
  }, [settings.terminal, theme, sessionId, publishTermDims]);

  useEffect(() => {
    if (!termRef.current) return;
    if (settings.terminal.renderer !== 'webgl') {
      sharedWebglContextPool.markHidden(sessionId);
      detachWebglAddon();
      return;
    }
    if (isTabActive) {
      sharedWebglContextPool.markVisible(sessionId);
      if (isPaneFocused) {
        sharedWebglContextPool.touch(sessionId);
      }
    } else {
      sharedWebglContextPool.markHidden(sessionId);
    }
  }, [settings.terminal.renderer, isTabActive, isPaneFocused, sessionId, detachWebglAddon]);

  // Lazily enable browser-native font ligatures only when explicitly enabled in Terminal Settings
  useEffect(() => {
    const term = termRef.current;
    if (!term) return;
    if (!settings.terminal.enableLigatures) {
      if (ligaturesAddonRef.current) {
        try {
          ligaturesAddonRef.current.dispose();
        } catch {
          // ignore
        }
        ligaturesAddonRef.current = null;
      }
      return;
    }
    if (ligaturesAddonRef.current) return;
    let cancelled = false;
    void import('../lib/terminalLigatures')
      .then(({ FlipLigaturesAddon }) => {
        if (cancelled || !termRef.current || ligaturesAddonRef.current) return;
        try {
          const addon = new FlipLigaturesAddon();
          termRef.current.loadAddon(addon);
          ligaturesAddonRef.current = addon;
        } catch {
          // Ignore ligature addon init failure in unsupported environments
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [
    settings.terminal.enableLigatures,
    settings.terminal.fontFamily,
    sessionId,
    isPendingTmuxPlaceholder,
  ]);

  // Lazily load `@xterm/addon-image` (Sixel + iTerm2 OSC 1337) only when enabled in Terminal Settings
  useEffect(() => {
    const term = termRef.current;
    if (!term) return;
    if (!settings.terminal.enableInlineImages) {
      if (imageAddonRef.current) {
        try {
          imageAddonRef.current.dispose();
        } catch {
          // ignore
        }
        imageAddonRef.current = null;
      }
      return;
    }
    if (imageAddonRef.current) return;
    let cancelled = false;
    void import('@xterm/addon-image')
      .then(({ ImageAddon }) => {
        if (cancelled || !termRef.current || imageAddonRef.current) return;
        try {
          const addon = new ImageAddon({
            sixelSupport: true,
            iipSupport: true,
            storageLimit: 64,
            pixelLimit: 16_777_216,
          });
          termRef.current.loadAddon(addon);
          imageAddonRef.current = addon;
        } catch {
          // Ignore image addon init failure in unsupported environments
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [settings.terminal.enableInlineImages, sessionId, isPendingTmuxPlaceholder]);

  useEffect(() => {
    return () => {
      try {
        ligaturesAddonRef.current?.dispose();
      } catch {
        // ignore
      }
      ligaturesAddonRef.current = null;
      try {
        imageAddonRef.current?.dispose();
      } catch {
        // ignore
      }
      imageAddonRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (!isTabActive) return;
    const term = termRef.current;
    const fit = fitRef.current;
    if (term && fit && containerRef.current?.offsetWidth) {
      requestAnimationFrame(() => {
        try {
          fit.fit();
          if (
            term.cols !== lastSentDimsRef.current.cols ||
            term.rows !== lastSentDimsRef.current.rows
          ) {
            lastSentDimsRef.current = { cols: term.cols, rows: term.rows };
            publishTermDims(term.cols, term.rows);
            void resizeSession(sessionId, term.cols, term.rows);
          }
        } catch {
          // ignore
        }
        if (isPaneFocused && !searchOpen) {
          term.focus();
        }
      });
    }
  }, [isTabActive, isPaneFocused, isZoomed, searchOpen, sessionId, publishTermDims]);

  useEffect(() => {
    if (searchOpen && isPaneFocused && isTabActive) {
      requestAnimationFrame(() => {
        searchInputRef.current?.focus();
        searchInputRef.current?.select();
      });
    }
  }, [searchOpen, isPaneFocused, isTabActive]);

  useEffect(() => {
    if (!termCtxMenu) return;
    const close = () => setTermCtxMenu(null);
    window.addEventListener('blur', close);
    return () => {
      window.removeEventListener('blur', close);
    };
  }, [termCtxMenu]);

  useEffect(() => {
    if (sessionInfo?.kind !== 'ssh' || sessionInfo?.state !== 'starting') {
      setConnectElapsedSec(0);
      return;
    }
    const t0 = Date.now();
    const timer = window.setInterval(() => {
      setConnectElapsedSec(Number(((Date.now() - t0) / 1000).toFixed(1)));
    }, 100);
    return () => window.clearInterval(timer);
  }, [sessionInfo?.kind, sessionInfo?.state]);

  const buildSearchDecorations = useCallback(() => {
    const accent = themeRef.current.colors.uiAccent || '#58a6ff';
    return {
      matchBackground: '#eab30844',
      matchBorder: '#eab30888',
      matchOverviewRuler: '#eab308aa',
      activeMatchBackground: accent,
      activeMatchBorder: accent,
      activeMatchColorOverviewRuler: accent,
    };
  }, []);

  const runSearch = useCallback(
    (
      direction: 'next' | 'prev',
      query = searchQuery,
      overrides?: { regex?: boolean; caseSensitive?: boolean; wholeWord?: boolean },
    ) => {
      const addon = searchRef.current;
      if (!addon) return;
      if (!query) {
        addon.clearDecorations();
        setSearchResults(null);
        return;
      }
      const opts = {
        regex: overrides?.regex ?? searchRegex,
        caseSensitive: overrides?.caseSensitive ?? searchCase,
        wholeWord: overrides?.wholeWord ?? searchWholeWord,
        incremental: direction === 'next',
        decorations: buildSearchDecorations(),
      };
      if (direction === 'next') {
        addon.findNext(query, opts);
      } else {
        addon.findPrevious(query, opts);
      }
    },
    [searchQuery, searchRegex, searchCase, searchWholeWord, buildSearchDecorations],
  );

  const handleCloseSearch = () => {
    searchRef.current?.clearDecorations();
    setSearchResults(null);
    onCloseSearch();
    termRef.current?.focus();
  };

  const handleContextMenu = (e: React.MouseEvent) => {
    e.preventDefault();
    if (settings.terminal.rightClickPaste) {
      void handlePasteFromClipboard();
      return;
    }
    onFocusPane(paneId);
    const hasSel = Boolean(termRef.current?.hasSelection());
    setTermCtxMenu({
      x: Math.max(8, Math.min(e.clientX, window.innerWidth - 220)),
      y: Math.max(8, Math.min(e.clientY, window.innerHeight - 310)),
      hasSelection: hasSel,
    });
  };

  const clearIfBlankTerminalSelection = useCallback((term: Terminal | null): boolean => {
    if (!term || !term.hasSelection() || typeof term.getSelectionPosition !== 'function') {
      return false;
    }
    const selPos = term.getSelectionPosition();
    if (!selPos) return false;
    const buf = term.buffer?.active;
    if (!buf) return false;
    const startRow = Math.min(selPos.start.y, selPos.end.y);
    const endRow = Math.max(selPos.start.y, selPos.end.y);
    for (let r = startRow; r <= endRow; r += 1) {
      if ((buf.getLine(r)?.translateToString(true).length ?? 0) > 0) {
        return false;
      }
    }
    term.clearSelection();
    return true;
  }, []);

  const pendingBlankSelCleanupRef = useRef<(() => void) | null>(null);
  useEffect(() => {
    return () => {
      pendingBlankSelCleanupRef.current?.();
      pendingBlankSelCleanupRef.current = null;
    };
  }, []);

  const handleHostMouseDown = (e: React.MouseEvent<HTMLDivElement>) => {
    dismissGhost();
    if (e.button === 0 && e.altKey && !e.metaKey && !e.ctrlKey && !e.shiftKey) {
      optionMouseDownRef.current = { clientX: e.clientX, clientY: e.clientY };
    } else {
      optionMouseDownRef.current = null;
    }
    // Catch drag-releases that finish outside `.terminal-host` (e.g. over divider/sidebar/sibling pane)
    // so accidental blank-area selections never remain stuck in the terminal.
    if (e.button === 0) {
      pendingBlankSelCleanupRef.current?.();
      const onWindowMouseUp = () => {
        window.removeEventListener('mouseup', onWindowMouseUp, true);
        pendingBlankSelCleanupRef.current = null;
        // Run after xterm's document mouseup finalizes selection
        queueMicrotask(() => {
          clearIfBlankTerminalSelection(termRef.current);
        });
      };
      pendingBlankSelCleanupRef.current = () => {
        window.removeEventListener('mouseup', onWindowMouseUp, true);
      };
      window.addEventListener('mouseup', onWindowMouseUp, true);
    }
  };

  const handleHostMouseUp = (e: React.MouseEvent<HTMLDivElement>) => {
    const down = optionMouseDownRef.current;
    optionMouseDownRef.current = null;
    const term = termRef.current;

    // Option + stationary Click: move cursor precisely within current shell command line
    // (leaves Option + Drag rectangular selection untouched).
    if (
      down &&
      term &&
      e.button === 0 &&
      e.altKey &&
      !e.metaKey &&
      !e.ctrlKey &&
      !e.shiftKey &&
      Math.hypot(e.clientX - down.clientX, e.clientY - down.clientY) <= 4 &&
      !term.hasSelection() &&
      term.buffer.active.type === 'normal' &&
      !isCommandExecutingRef.current &&
      !sessionInfoRef.current?.tmuxBinding &&
      !isBroadcastTargetRef.current &&
      sessionInfoRef.current?.state === 'running'
    ) {
      const hostEl = containerRef.current;
      const screenEl = (hostEl?.querySelector('.xterm-screen') as HTMLElement | null) ?? hostEl;
      const rect = screenEl?.getBoundingClientRect();
      if (rect && rect.width > 0 && rect.height > 0) {
        const cellW = rect.width / Math.max(1, term.cols);
        const cellH = rect.height / Math.max(1, term.rows);
        const clickCol = Math.max(
          0,
          Math.min(term.cols - 1, Math.floor((e.clientX - rect.left) / cellW)),
        );
        const clickRow = Math.max(
          0,
          Math.min(term.rows - 1, Math.floor((e.clientY - rect.top) / cellH)),
        );
        const clickAbsLine = term.buffer.active.viewportY + clickRow;
        const move = computeOptionClickCursorMoves({
          buffer: term.buffer.active,
          clickAbsLine,
          clickCol,
          oscPromptAnchor: oscPromptAnchorRef.current,
        });
        if (move) {
          dismissGhost();
          invalidatePathTabRef.current();
          sendCompletionTextRef.current(move.sequence);
          return;
        }
      }
    }

    // Clear accidental drag-selections that cover ONLY completely blank terminal rows
    // (e.g. dragging over empty space below the prompt) so no jarring empty highlight block lingers.
    if (clearIfBlankTerminalSelection(term)) {
      return;
    }

    if (!settingsRef.current.terminal.copyOnSelect) return;
    if (term && term.hasSelection()) {
      const sel = term.getSelection();
      if (sel) {
        void clipboardWriteText(sel).then(() => {
          onNotifyRef.current?.(tRef.current('pane.copied'), 'ok');
        });
      }
    }
  };

  const sessionState = sessionInfo?.state ?? 'running';
  const isSsh = sessionInfo?.kind === 'ssh';
  const isStarting = sessionState === 'starting';
  const isEnded = sessionState === 'exited' || sessionState === 'failed';

  // Track xterm buffer line bounds for each Command Block using live OSC 133 / 1337 IMarkers
  // so fast commands (e.g. `ll`, `ls -laR`) pin exact start/end lines without premature endMarker freeze.
  useEffect(() => {
    const term = termRef.current;
    if (!term) return;
    const curAbsLine = term.buffer.active.baseY + term.buffer.active.cursorY;
    const unlinkedSpans = () =>
      oscCommandSpansRef.current.filter(
        (s) => !s.blockId && !s.startMarker.isDisposed && s.startMarker.line >= 0,
      );

    for (let idx = 0; idx < commandBlocks.length; idx += 1) {
      const blk = commandBlocks[idx];
      let span = blockSpanMapRef.current.get(blk.id);
      if (!span) {
        const candidates = unlinkedSpans();
        const blkCmd = blk.command.trim();
        // Prefer an unlinked OSC span with matching decoded command text (search newest-first for latest block)
        let picked: (typeof candidates)[number] | undefined;
        if (blkCmd) {
          for (let i = candidates.length - 1; i >= 0; i -= 1) {
            if (candidates[i].command?.trim() === blkCmd) {
              picked = candidates[i];
              break;
            }
          }
        }
        if (!picked && candidates.length > 0) {
          picked =
            idx === commandBlocks.length - 1
              ? candidates[candidates.length - 1]
              : candidates[0];
        }
        if (picked) {
          picked.blockId = blk.id;
          if (!picked.command && blkCmd) picked.command = blkCmd;
          span = picked;
          blockSpanMapRef.current.set(blk.id, span);
        } else {
          let enterMarker: IMarker | undefined;
          while (fallbackEnterMarkersRef.current.length > 0 && !enterMarker) {
            const candidate = fallbackEnterMarkersRef.current.shift();
            if (candidate && !candidate.isDisposed && candidate.line >= 0) {
              enterMarker = candidate;
            }
          }
          if (enterMarker) {
            span = {
              blockId: blk.id,
              command: blkCmd || undefined,
              startMarker: enterMarker,
              isFallback: true,
              createdAt: Date.now(),
            };
            blockSpanMapRef.current.set(blk.id, span);
          }
        }
      }

      if (span && !span.startMarker.isDisposed && span.startMarker.line >= 0) {
        // NEVER freeze `endMarker` here on `blk.exitCode !== null`: Tauri `CommandFinished` often
        // arrives before xterm's async write buffer has rendered the command output & `OSC 133;D`.
        // `OSC 133;D` pins the exact post-output end line once xterm finishes parsing the chunk.
        const endLine =
          span.endMarker && !span.endMarker.isDisposed && span.endMarker.line >= 0
            ? span.endMarker.line
            : undefined;
        blockLinesRef.current.set(blk.id, { start: span.startMarker.line, end: endLine });
      } else {
        const existing = blockLinesRef.current.get(blk.id);
        if (!existing) {
          const livePrompts = promptMarkersRef.current.filter((m) => !m.isDisposed && m.line >= 0);
          const prevPromptLine =
            livePrompts.length >= 2
              ? livePrompts[livePrompts.length - 2].line
              : livePrompts.length === 1 && livePrompts[0].line < curAbsLine
                ? livePrompts[0].line
                : Math.max(0, curAbsLine - 1);
          blockLinesRef.current.set(blk.id, {
            start: prevPromptLine,
            end: undefined,
          });
        }
      }
    }
    recomputeStickyRef.current();
  }, [commandBlocks, settings.terminal.stickyCommandHeader]);

  // Auto-close inline SFTP & stop telemetry when session ends
  useEffect(() => {
    if (isEnded) {
      setInlineSftpOpen(false);
      setStatsEnabled(false);
      setHostStats(null);
    }
  }, [isEnded]);

  // Opt-in on-demand remote SSH host resource telemetry (5s interval ONLY when enabled & visible)
  useEffect(() => {
    if (!statsEnabled || !isSsh || sessionState !== 'running' || !isTabActive) return;
    let cancelled = false;
    let consecutiveFailures = 0;
    let hasSucceededOnce = false;
    const poll = async () => {
      try {
        const res = await getSessionHostStats(sessionId);
        if (!cancelled) {
          consecutiveFailures = 0;
          hasSucceededOnce = true;
          setHostStats(res);
        }
      } catch (err) {
        if (cancelled) return;
        consecutiveFailures += 1;
        // Stop polling immediately if the very first exec fails (e.g. restricted / non-POSIX shell),
        // or after 2 consecutive transient failures.
        if (!hasSucceededOnce || consecutiveFailures >= 2) {
          setStatsEnabled(false);
          setHostStats(null);
          const detail = (err as { detail?: string })?.detail || String(err);
          onNotifyRef.current?.(`Host stats unavailable: ${detail}`, 'warn');
        }
      }
    };
    void poll();
    const timer = window.setInterval(() => void poll(), 5000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [statsEnabled, isSsh, sessionState, isTabActive, sessionId]);

  const extractBlockOutputWithMeta = useCallback(
    (blockId: string): { text: string; evicted: boolean } => {
      const term = termRef.current;
      if (!term) return { text: '', evicted: true };
      const buf = term.buffer.active;
      const range = blockLinesRef.current.get(blockId);
      if (!range) {
        return { text: '', evicted: true };
      }
      const total = buf.baseY + buf.cursorY;
      if (range.start >= buf.length) {
        return { text: '', evicted: true };
      }
      const start = Math.max(0, range.start);
      const end =
        range.end !== undefined
          ? Math.min(buf.length - 1, range.end)
          : Math.min(buf.length - 1, total);
      const lines: string[] = [];
      for (let i = start; i <= end; i += 1) {
        const ln = buf.getLine(i)?.translateToString(true);
        if (ln !== undefined) lines.push(ln);
      }
      return { text: lines.join('\n').trim(), evicted: false };
    },
    [],
  );

  const extractBlockOutput = useCallback(
    (blockId: string): string => {
      const meta = extractBlockOutputWithMeta(blockId);
      if (!meta.evicted) return meta.text;
      const term = termRef.current;
      if (!term) return '';
      const buf = term.buffer.active;
      const total = buf.baseY + buf.cursorY;
      const start = Math.max(0, total - 40);
      const end = Math.min(buf.length - 1, total);
      const lines: string[] = [];
      for (let i = start; i <= end; i += 1) {
        const ln = buf.getLine(i)?.translateToString(true);
        if (ln !== undefined) lines.push(ln);
      }
      return lines.join('\n').trim();
    },
    [extractBlockOutputWithMeta],
  );

  const fetchBlockDetail = useCallback(
    async (blockId: string): Promise<CommandBlockDetail | null> => {
      const cached = blockDetailCacheRef.current.get(blockId);
      if (cached) return cached;
      try {
        const detail = await getCommandBlockDetail(sessionId, blockId);
        if (detail.block.exitCode !== null) {
          blockDetailCacheRef.current.set(blockId, detail);
        }
        return detail;
      } catch {
        return null;
      }
    },
    [sessionId],
  );

  const resolveBlockOutputAsync = useCallback(
    async (
      blockId: string,
    ): Promise<{ text: string; evicted: boolean; exact: boolean; truncated: boolean }> => {
      const detail = await fetchBlockDetail(blockId);
      if (
        detail &&
        !detail.outputEvicted &&
        !detail.altScreen &&
        detail.capturedOutput !== undefined &&
        detail.capturedOutput !== null
      ) {
        const res = {
          text: detail.capturedOutput,
          evicted: false,
          exact: true,
          truncated: detail.outputTruncated,
        };
        setResolvedBlockOutputs((prev) => ({ ...prev, [blockId]: res }));
        return res;
      }
      const sb = extractBlockOutputWithMeta(blockId);
      const res = { text: sb.text, evicted: sb.evicted, exact: false, truncated: false };
      setResolvedBlockOutputs((prev) => ({ ...prev, [blockId]: res }));
      return res;
    },
    [fetchBlockDetail, extractBlockOutputWithMeta],
  );

  const openLensCard = useCallback(
    (blockId: string) => {
      const reqSeq = ++lensReqSeqRef.current;
      setTimelineOpen(false);
      setLogsOpen(false);
      setInlineSftpOpen(false);
      setLensCardBlockId(blockId);
      const cached = blockDetailCacheRef.current.get(blockId) ?? null;
      setLensCardDetail(cached);
      if (cached) {
        setLensCardLoading(false);
        return;
      }
      setLensCardLoading(true);
      void fetchBlockDetail(blockId).then((detail) => {
        if (lensReqSeqRef.current !== reqSeq) return;
        setLensCardDetail(detail);
        setLensCardLoading(false);
      });
    },
    [fetchBlockDetail],
  );
  openLensCardRef.current = openLensCard;

  const handleBlockFaultHandoff = useCallback(
    async (blockId: string, fallbackBlock?: CommandBlock) => {
      onFocusPane(paneId);
      try {
        const bundle = await buildFaultHandoff({
          kind: 'single_pane_block',
          sessionId,
          blockId,
        });
        if (onFaultHandoff) {
          onFaultHandoff(bundle);
          return;
        }
        onExplainError?.(bundle.contextText);
      } catch (err) {
        if (fallbackBlock && onExplainError) {
          const res = await resolveBlockOutputAsync(fallbackBlock.id);
          const out = !res.evicted ? res.text : extractBlockOutput(fallbackBlock.id);
          onExplainError(buildFailedBlockExplainContext(fallbackBlock, out));
        } else {
          onNotify?.((err as { detail?: string })?.detail || String(err), 'danger');
        }
      }
    },
    [
      onFocusPane,
      paneId,
      sessionId,
      onFaultHandoff,
      onExplainError,
      resolveBlockOutputAsync,
      extractBlockOutput,
      onNotify,
    ],
  );

  const handleCopyBlockFaultContext = useCallback(
    async (blockId: string) => {
      try {
        const bundle = await buildFaultHandoff({
          kind: 'single_pane_block',
          sessionId,
          blockId,
        });
        await clipboardWriteText(bundle.markdown);
        onNotify?.(t('ai.faultContextCopied'), 'ok');
      } catch (err) {
        onNotify?.((err as { detail?: string })?.detail || String(err), 'danger');
      }
    },
    [sessionId, onNotify, t],
  );

  const handleOpenSaveBlockAsSnippet = async (blk: CommandBlock) => {
    const cmd = blk.command.trim();
    if (!cmd) return;
    const defaultLabel = cmd.split(/\s+/).slice(0, 4).join(' ').slice(0, 48);
    setSaveSnippetDraft({
      label: defaultLabel,
      script: cmd,
      secretRules: [],
      checking: true,
      saving: false,
    });
    try {
      const check = await redactCheckText(cmd);
      setSaveSnippetDraft((cur) =>
        cur
          ? {
              ...cur,
              checking: false,
              secretRules: check.hadSecrets ? check.hits.map((h) => h.kind) : [],
            }
          : null,
      );
    } catch {
      setSaveSnippetDraft((cur) => (cur ? { ...cur, checking: false } : null));
    }
  };

  const handleConfirmSaveBlockSnippet = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!saveSnippetDraft) return;
    const label = saveSnippetDraft.label.trim();
    const script = saveSnippetDraft.script.trim();
    if (!label || !script) return;
    setSaveSnippetDraft((cur) => (cur ? { ...cur, checking: true } : null));
    try {
      const check = await redactCheckText(script);
      if (check.hadSecrets) {
        setSaveSnippetDraft((cur) =>
          cur
            ? {
                ...cur,
                checking: false,
                secretRules: check.hits.map((h) => h.kind),
              }
            : null,
        );
        return;
      }
      setSaveSnippetDraft((cur) => (cur ? { ...cur, checking: false, saving: true } : null));
      await saveSnippet({
        label,
        script,
        folder: null,
        tags: ['from-block'],
      });
      setSaveSnippetDraft(null);
      onSnippetSaved?.();
      onNotify?.(`${t('block.saveSnippetSaved')}: ${label}`, 'ok');
    } catch (err) {
      setSaveSnippetDraft((cur) =>
        cur ? { ...cur, checking: false, saving: false } : null,
      );
      onNotify?.((err as { detail?: string })?.detail || String(err), 'danger');
    }
  };

  // Close M3 Diff / Save-as-Snippet / Command Lens overlays cleanly on Escape
  useEffect(() => {
    if (!saveSnippetDraft && compareBlockIds.length !== 2 && !lensCardBlockId) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        if (saveSnippetDraft) setSaveSnippetDraft(null);
        else if (compareBlockIds.length === 2) setCompareBlockIds([]);
        else if (lensCardBlockId) {
          setLensCardBlockId(null);
          setLensCardDetail(null);
        }
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [saveSnippetDraft, compareBlockIds.length, lensCardBlockId]);

  useEffect(() => {
    if (compareBlockIds.length !== 2) return;
    for (const id of compareBlockIds) {
      if (!resolvedBlockOutputs[id]) {
        void resolveBlockOutputAsync(id);
      }
    }
  }, [compareBlockIds, resolvedBlockOutputs, resolveBlockOutputAsync]);

  const comparePair = useMemo(() => {
    if (compareBlockIds.length !== 2) return null;
    const blkA = effectiveBlocks.find((b) => b.id === compareBlockIds[0]);
    const blkB = effectiveBlocks.find((b) => b.id === compareBlockIds[1]);
    if (!blkA || !blkB) return null;
    const outA = resolvedBlockOutputs[blkA.id] ?? extractBlockOutputWithMeta(blkA.id);
    const outB = resolvedBlockOutputs[blkB.id] ?? extractBlockOutputWithMeta(blkB.id);
    return {
      blkA,
      blkB,
      outA,
      outB,
      diff: computeLineDiff(outA.text, outB.text),
    };
  }, [compareBlockIds, effectiveBlocks, resolvedBlockOutputs, extractBlockOutputWithMeta]);

  const copyLogsAndError = () => {
    const lines = connectionLogs.map(
      (l) => `[${l.stage}] (${l.level}) ${l.message}`,
    );
    if (sessionInfo?.errorPayload) {
      lines.push(
        `ERROR: code=${sessionInfo.errorPayload.code} stage=${sessionInfo.errorPayload.stage} retryable=${sessionInfo.errorPayload.retryable} detail=${sessionInfo.errorPayload.detail}`,
      );
    }
    void clipboardWriteText(lines.join('\n'));
  };

  const showStatusBar = settings.appearance.showStatusBar !== false;
  const cols = termDims.cols || termRef.current?.cols || sessionInfo?.cols || 0;
  const rows = termDims.rows || termRef.current?.rows || sessionInfo?.rows || 0;
  const siStatus = sessionInfo?.shellIntegrationStatus;
  const siDotColor =
    siStatus === 'active'
      ? 'var(--ui-ok)'
      : siStatus === 'injecting'
        ? 'var(--ui-warn)'
        : 'var(--ui-text-muted)';

  const formatUnlockCountdown = (secs: number) => {
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return `${m}:${String(s).padStart(2, '0')}`;
  };

  return (
    <div
      className={`terminal-pane ${isPaneFocused ? 'is-focused' : isSplitPane ? 'is-unfocused-split' : ''} ${envTag === 'prod' ? 'is-env-prod' : ''} ${isBroadcastTarget ? 'is-broadcast-target' : ''} ${bellFlash ? 'is-bell-flash' : ''}`}
      data-pane-id={paneId}
      data-tab-id={tabId ?? ''}
      onMouseDown={() => onFocusPane(paneId)}
      onContextMenu={handleContextMenu}
    >
      {(isSplitPane || isZoomed || broadcastMode !== 'off') && (
        <div
          className={`pane-micro-hdr ${isPaneFocused ? 'is-focused' : ''} ${isBroadcastTarget ? 'is-broadcast' : ''} ${isSplitPane && !isPip ? 'is-draggable' : ''}`}
          onPointerDown={startPaneHeaderDrag}
        >
          <div
            className="pane-micro-left"
            title={isSplitPane && !isPip ? t('split.dragPaneHint') : undefined}
          >
            <span className={`status-dot status-${sessionState}`} />
            {envTag && envTag !== 'local' && <EnvironmentBadge env={envTag} t={t} />}
            {isProtectedHost && (
              <span
                className={`protection-pill ${tempUnlock ? 'is-unlocked' : protectionMode === 'strict_readonly' ? 'is-strict' : 'is-guarded'}`}
              >
                {protectionMode === 'strict_readonly'
                  ? t('protect.badgeStrict')
                  : t('protect.badgeGuarded')}
                {tempUnlock ? ` (${formatUnlockCountdown(unlockRemainingSecs)})` : ''}
              </span>
            )}
            <span className="pane-micro-title">{sessionInfo?.title ?? 'terminal'}</span>
            {sessionInfo?.tmuxBinding && (
              <span className="mini-tag" style={{ fontSize: 10 }}>
                tmux · {sessionInfo.tmuxBinding.sessionName}
                {sessionInfo.tmuxBinding.readOnly ? ` (${t('tmux.readOnlyBadge')})` : ''}
              </span>
            )}
            {isBroadcastTarget && (
              <span className="broadcast-pill">
                <Radio size={10} />
                {t('broadcast.active')}
              </span>
            )}
            {sessionInfo?.cwd && <span className="pane-micro-cwd">{sessionInfo.cwd}</span>}
          </div>
          <div className="pane-micro-right">
            {broadcastMode === 'selected' && onToggleBroadcastPane && (
              <button
                type="button"
                className={`micro-action-btn ${isBroadcastTarget ? 'is-broadcast-on' : ''}`}
                onClick={(e) => {
                  e.stopPropagation();
                  onToggleBroadcastPane();
                }}
              >
                <Radio size={11} />
                <span>{isBroadcastTarget ? 'ON' : 'OFF'}</span>
              </button>
            )}
            {onToggleZoom && !isPip && (
              <button
                type="button"
                className="micro-action-btn micro-zoom-btn"
                title={isZoomed ? t('tab.unzoomPane') : t('tab.zoomPane')}
                onClick={(e) => {
                  e.stopPropagation();
                  onToggleZoom();
                }}
              >
                {isZoomed ? <Minimize2 size={11} /> : <Maximize2 size={11} />}
                <span className="micro-kbd-hint">{isZoomed ? t('pane.unzoom') : '⌘⇧↵'}</span>
              </button>
            )}
            {isSplitPane && onDetachPaneToTab && !isPip && (
              <button
                type="button"
                className="micro-action-btn"
                title={t('pane.detachToTab')}
                aria-label={t('pane.detachToTab')}
                onClick={(e) => {
                  e.stopPropagation();
                  onDetachPaneToTab();
                }}
              >
                <ExternalLink size={11} />
              </button>
            )}
            {onParkPane && !isPip && (
              <button
                type="button"
                className="micro-action-btn"
                title={`${t('park.parkPane')} (⌃⇧↓)`}
                onClick={(e) => {
                  e.stopPropagation();
                  onParkPane();
                }}
              >
                <Inbox size={11} />
              </button>
            )}
            {onFloatPipPane && !isPip && (
              <button
                type="button"
                className="micro-action-btn"
                title={`${t('park.floatPip')} (⌃⌘P)`}
                onClick={(e) => {
                  e.stopPropagation();
                  onFloatPipPane();
                }}
              >
                <PictureInPicture2 size={11} />
              </button>
            )}
            <button
              type="button"
              className="micro-action-btn"
              title={t('pane.closePane')}
              onClick={(e) => {
                e.stopPropagation();
                onClosePane(paneId);
              }}
            >
              <X size={12} />
            </button>
          </div>
        </div>
      )}
      {truncatedBanner && (
        <div className="pane-banner pane-banner-warn">
          <span>{t('pane.truncated')}</span>
          <button
            className="pane-banner-btn"
            onClick={() => setTruncatedBanner(false)}
          >
            {t('pane.close')}
          </button>
        </div>
      )}

      {pendingTmuxRestore && !isPendingTmuxPlaceholder && onConfirmPendingTmuxRestore && (
        <div
          className="pane-banner"
          style={{
            background: 'var(--ui-surface)',
            borderBottom: '1px solid var(--ui-border)',
            justifyContent: 'space-between',
            gap: 8,
            flexWrap: 'wrap',
          }}
          onMouseDown={(e) => e.stopPropagation()}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <strong style={{ fontSize: 12 }}>
              {t('tmux.pendingRestoreTitle')}: {pendingTmuxRestore.sessionName}
              {pendingTmuxRestore.hostLabel ? ` @ ${pendingTmuxRestore.hostLabel}` : ''}
            </strong>
            <span className="muted-text" style={{ fontSize: 11 }}>
              {t('tmux.pendingRestoreDesc')}
            </span>
          </div>
          <div style={{ display: 'flex', gap: 6 }}>
            <button
              type="button"
              className="btn-primary btn-xs"
              onClick={() => onConfirmPendingTmuxRestore(paneId, pendingTmuxRestore)}
            >
              {t('tmux.reattach')}
            </button>
            <button
              type="button"
              className="btn-secondary btn-xs"
              onClick={() => setTmuxDrawerOpen(true)}
            >
              {t('tmux.manageTmux')}
            </button>
          </div>
        </div>
      )}

      {isSsh && isStarting && (
        <div className="ssh-connect-overlay" onMouseDown={(e) => e.stopPropagation()}>
          <div className="ssh-connect-card">
            <div className="ssh-connect-head">
              <div className="ssh-connect-title-wrap">
                <span className="status-dot status-starting" />
                <strong>
                  {sessionInfo?.connectionStage === 'reconnecting'
                    ? `${t('pane.reconnecting')} (#${sessionInfo.reconnectAttempt}/5)`
                    : sessionInfo?.title || sessionInfo?.shell || 'SSH'}
                </strong>
              </div>
              <span className="mono-xs muted-text tabular-nums">{connectElapsedSec.toFixed(1)}s</span>
            </div>
            {sessionInfo?.shell && (
              <div className="ssh-connect-sub mono-xs muted-text">{sessionInfo.shell}</div>
            )}
            <div className="ssh-stage-stepper">
              {SSH_HANDSHAKE_STEPS.map((st, idx) => {
                const activeIdx = sshStageIndex(sessionInfo?.connectionStage);
                const done = idx < activeIdx;
                const active = idx === activeIdx;
                return (
                  <div
                    key={st.key}
                    className={`ssh-stage-pill ${done ? 'is-done' : active ? 'is-active' : ''}`}
                  >
                    <span className="ssh-stage-dot">
                      {done ? <Check size={9} strokeWidth={2.6} /> : idx + 1}
                    </span>
                    <span>{st.label}</span>
                  </div>
                );
              })}
            </div>
            <div className="ssh-connect-actions">
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => setLogsOpen((v) => !v)}
              >
                <ScrollText size={12} /> {t('pane.logs')} ({connectionLogs.length})
              </button>
              <button
                type="button"
                className="btn-ghost btn-xs text-danger"
                onClick={() => onClosePane(paneId)}
              >
                {t('pane.cancelConnect')}
              </button>
            </div>
          </div>
        </div>
      )}

      {searchOpen && isPaneFocused && (
        <div
          className={`pane-search-bar ${searchQuery && searchResults && searchResults.count === 0 ? 'is-no-match' : ''}`}
          onMouseDown={(e) => e.stopPropagation()}
        >
          <input
            ref={searchInputRef}
            className="pane-search-input"
            value={searchQuery}
            aria-label={t('pane.searchPlaceholder')}
            placeholder={t('pane.searchPlaceholder')}
            onChange={(e) => {
              const v = e.target.value;
              setSearchQuery(v);
              runSearch('next', v);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                e.preventDefault();
                handleCloseSearch();
              } else if (e.key === 'Enter') {
                e.preventDefault();
                runSearch(e.shiftKey ? 'prev' : 'next');
              }
            }}
          />
          {searchQuery && searchResults && (
            <span
              className={`search-match-count tabular-nums ${searchResults.count === 0 ? 'is-empty' : ''}`}
            >
              {searchResults.count > 0
                ? `${searchResults.index + 1} / ${searchResults.count}`
                : '0 / 0'}
            </span>
          )}
          <button
            type="button"
            className={`search-toggle ${searchCase ? 'active' : ''}`}
            aria-label={t('pane.searchCase')}
            aria-pressed={searchCase}
            title={t('pane.searchCase')}
            onClick={() => {
              const next = !searchCase;
              setSearchCase(next);
              runSearch('next', searchQuery, { caseSensitive: next });
            }}
          >
            Aa
          </button>
          <button
            type="button"
            className={`search-toggle ${searchWholeWord ? 'active' : ''}`}
            aria-label={t('pane.searchWholeWord')}
            aria-pressed={searchWholeWord}
            title={t('pane.searchWholeWord')}
            onClick={() => {
              const next = !searchWholeWord;
              setSearchWholeWord(next);
              runSearch('next', searchQuery, { wholeWord: next });
            }}
          >
            W
          </button>
          <button
            type="button"
            className={`search-toggle ${searchRegex ? 'active' : ''}`}
            aria-label={t('pane.searchRegex')}
            aria-pressed={searchRegex}
            title={t('pane.searchRegex')}
            onClick={() => {
              const next = !searchRegex;
              setSearchRegex(next);
              runSearch('next', searchQuery, { regex: next });
            }}
          >
            .*
          </button>
          <button
            type="button"
            className="search-nav-btn"
            aria-label={t('pane.searchPrev')}
            title={t('pane.searchPrev')}
            onClick={() => runSearch('prev')}
          >
            ↑
          </button>
          <button
            type="button"
            className="search-nav-btn"
            aria-label={t('pane.searchNext')}
            title={t('pane.searchNext')}
            onClick={() => runSearch('next')}
          >
            ↓
          </button>
          <IconButton
            label={t('pane.close')}
            className="search-nav-btn"
            title={t('pane.close')}
            onClick={handleCloseSearch}
          >
            <X size={12} />
          </IconButton>
        </div>
      )}

      {isPendingTmuxPlaceholder && pendingTmuxRestore ? (
        <div
          className="terminal-host"
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: 24,
            background: 'var(--ui-bg)',
          }}
          onMouseDown={(e) => e.stopPropagation()}
        >
          <div
            style={{
              maxWidth: 460,
              width: '100%',
              padding: 18,
              borderRadius: 10,
              border: '1px solid var(--ui-border)',
              background: 'var(--ui-surface)',
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <strong style={{ fontSize: 13.5 }}>
                {t('tmux.pendingRestoreTitle')}
              </strong>
              <span className="mini-tag mono-xs">
                tmux:{pendingTmuxRestore.sessionName}
              </span>
              {pendingTmuxRestore.socketName && (
                <span className="mini-tag mono-xs">-L {pendingTmuxRestore.socketName}</span>
              )}
              {pendingTmuxRestore.readOnly && (
                <span className="mini-tag">{t('tmux.readOnlyBadge')}</span>
              )}
            </div>
            {pendingTmuxRestore.hostLabel && (
              <div className="mono-xs muted-text">
                {pendingTmuxRestore.hostLabel}
                {pendingTmuxRestore.sessionId ? ` (${pendingTmuxRestore.sessionId})` : ''}
              </div>
            )}
            <div className="muted-text" style={{ fontSize: 12, lineHeight: 1.5 }}>
              {t('tmux.pendingRestoreDesc')}
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 4 }}>
              {onConfirmPendingTmuxRestore && (
                <button
                  type="button"
                  className="btn-primary btn-xs"
                  onClick={() => onConfirmPendingTmuxRestore(paneId, pendingTmuxRestore)}
                >
                  {t('tmux.reattach')}
                </button>
              )}
              <button
                type="button"
                className="btn-secondary btn-xs"
                onClick={() => setTmuxDrawerOpen(true)}
              >
                {t('tmux.manageTmux')}
              </button>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => onClosePane(paneId)}
              >
                {t('pane.close')}
              </button>
            </div>
          </div>
        </div>
      ) : (
        <div
          className="terminal-host"
          ref={containerRef}
          onMouseDown={handleHostMouseDown}
          onMouseUp={handleHostMouseUp}
          onPaste={(e) => {
            e.preventDefault();
          }}
        />
      )}

      {stickyBlock && !isEnded && !isPendingTmuxPlaceholder && settings.terminal.stickyCommandHeader !== false && (
        <div
          className="sticky-cmd-header"
          style={
            isSplitPane || isZoomed || broadcastMode !== 'off'
              ? { top: 32 }
              : undefined
          }
          onMouseDown={(e) => e.stopPropagation()}
        >
          <button
            type="button"
            className="sticky-cmd-main"
            title={`${stickyBlock.block.command} (${t('sticky.jumpTop')})`}
            onClick={() => {
              termRef.current?.scrollToLine(stickyBlock.startLine);
              termRef.current?.focus();
            }}
          >
            <span
              className={`sticky-cmd-dot ${
                stickyBlock.block.exitCode === null
                  ? 'is-running'
                  : stickyBlock.block.exitCode === 0
                    ? 'is-ok'
                    : 'is-err'
              }`}
            />
            <code className="sticky-cmd-text">$ {stickyBlock.block.command}</code>
            {stickyBlock.block.exitCode !== null ? (
              <span
                className={`sticky-cmd-meta ${stickyBlock.block.exitCode === 0 ? 'text-ok' : 'text-danger'}`}
              >
                exit {stickyBlock.block.exitCode}
                {stickyBlock.block.durationMs != null
                  ? ` · ${
                      stickyBlock.block.durationMs >= 1000
                        ? `${(stickyBlock.block.durationMs / 1000).toFixed(1)}s`
                        : `${stickyBlock.block.durationMs}ms`
                    }`
                  : ''}
              </span>
            ) : (
              <span className="sticky-cmd-meta">{t('sticky.running')}</span>
            )}
            <ArrowUp size={11} className="sticky-cmd-jump-ico" />
          </button>
          {(onFaultHandoff || onExplainError) && (
            <button
              type="button"
              className="sticky-cmd-ai-btn"
              title={t('sticky.askAi')}
              onClick={() => void handleBlockFaultHandoff(stickyBlock.block.id, stickyBlock.block)}
            >
              <Sparkles size={11} />
              <span>AI</span>
            </button>
          )}
        </div>
      )}

      {scrolledUp && !isEnded && (
        <button
          type="button"
          className={`scroll-bottom-pill ${hasNewOutput ? 'has-new' : ''}`}
          onMouseDown={(e) => e.stopPropagation()}
          onClick={() => {
            termRef.current?.scrollToBottom();
            scrolledUpRef.current = false;
            setScrolledUp(false);
            setHasNewOutput(false);
            termRef.current?.focus();
          }}
        >
          {hasNewOutput && <span className="scroll-new-dot" />}
          <ArrowDown size={12} strokeWidth={2.1} />
          <span>{hasNewOutput ? t('pane.newOutput') : t('pane.scrollBottom')}</span>
        </button>
      )}

      {termCtxMenuPresence.mounted && retainedTermCtxMenu && (
        <Drawer
          open={Boolean(termCtxMenu)}
          externalPhase={termCtxMenuPresence.phase}
          onClose={() => setTermCtxMenu(null)}
          modal={false}
          closeOnClickOutside
          autoFocus={false}
          restoreFocus={false}
          ariaLabel={sessionInfo?.title || 'Terminal'}
          className="ui-ctx-menu anim-popover"
          style={{
            left: retainedTermCtxMenu.x,
            top: retainedTermCtxMenu.y,
            minWidth: 204,
          }}
        >
          <button
            type="button"
            className="ui-ctx-item"
            disabled={!retainedTermCtxMenu.hasSelection || termCtxMenuPresence.phase === 'exiting'}
            onClick={() => {
              const sel = termRef.current?.getSelection() ?? '';
              if (sel) {
                void clipboardWriteText(sel);
                termRef.current?.clearSelection();
                onNotify?.(t('pane.copied'), 'ok');
              }
              setTermCtxMenu(null);
              termRef.current?.focus();
            }}
          >
            <span className="ctx-item-label"><Copy size={12} /> {t('pane.ctxCopy')}</span>
            <kbd className="ctx-kbd">⌘C</kbd>
          </button>
          {retainedTermCtxMenu.hasSelection && (
            <>
              <button
                type="button"
                className="ui-ctx-item"
                onClick={() => {
                  const sel = termRef.current?.getSelection() ?? '';
                  const pos = termRef.current?.getSelectionPosition();
                  setTermCtxMenu(null);
                  if (!sel.trim()) return;
                  void buildFaultHandoff({
                    kind: 'terminal_selection',
                    sessionId,
                    selection: sel,
                    startLine: pos ? pos.start.y + 1 : null,
                    endLine: pos ? pos.end.y + 1 : null,
                  })
                    .then((bundle) => {
                      onFaultHandoff?.(bundle);
                    })
                    .catch((err) => {
                      onNotify?.((err as { detail?: string })?.detail || String(err), 'danger');
                    });
                }}
              >
                <span className="ctx-item-label">
                  <Sparkles size={12} /> {t('pane.ctxAiTroubleshootSelection')}
                </span>
                <kbd className="ctx-kbd">⌥⌘L</kbd>
              </button>
              <button
                type="button"
                className="ui-ctx-item"
                onClick={() => {
                  const sel = termRef.current?.getSelection() ?? '';
                  const pos = termRef.current?.getSelectionPosition();
                  setTermCtxMenu(null);
                  if (!sel.trim()) return;
                  void buildFaultHandoff({
                    kind: 'terminal_selection',
                    sessionId,
                    selection: sel,
                    startLine: pos ? pos.start.y + 1 : null,
                    endLine: pos ? pos.end.y + 1 : null,
                  })
                    .then((bundle) => {
                      void clipboardWriteText(bundle.markdown);
                      onNotify?.(t('handoff.selectionCopied'), 'ok');
                    })
                    .catch((err) => {
                      onNotify?.((err as { detail?: string })?.detail || String(err), 'danger');
                    });
                  termRef.current?.focus();
                }}
              >
                <span className="ctx-item-label">
                  <Copy size={12} /> {t('pane.ctxCopyRedactedContext')}
                </span>
              </button>
            </>
          )}
          <button
            type="button"
            className="ui-ctx-item"
            onClick={() => {
              setTermCtxMenu(null);
              void handlePasteFromClipboard();
              termRef.current?.focus();
            }}
          >
            <span className="ctx-item-label">{t('pane.ctxPaste')}</span>
            <kbd className="ctx-kbd">⌘V</kbd>
          </button>
          <button
            type="button"
            className="ui-ctx-item"
            onClick={() => {
              termRef.current?.selectAll();
              setTermCtxMenu(null);
            }}
          >
            <span className="ctx-item-label">{t('pane.ctxSelectAll')}</span>
          </button>
          <div className="ui-ctx-sep" />
          {onOpenSearch && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                setTermCtxMenu(null);
                onOpenSearch();
              }}
            >
              <span className="ctx-item-label"><Search size={12} /> {t('pane.ctxFind')}</span>
              <kbd className="ctx-kbd">⌘F</kbd>
            </button>
          )}
          <button
            type="button"
            className="ui-ctx-item"
            onClick={() => {
              termRef.current?.clear();
              termRef.current?.scrollToBottom();
              scrolledUpRef.current = false;
              setScrolledUp(false);
              setHasNewOutput(false);
              setTermCtxMenu(null);
              termRef.current?.focus();
            }}
          >
            <span className="ctx-item-label"><Eraser size={12} /> {t('pane.ctxClear')}</span>
            <kbd className="ctx-kbd">⌘⇧K</kbd>
          </button>
          {(onSplitRight || onSplitDown) && <div className="ui-ctx-sep" />}
          {onSplitRight && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                setTermCtxMenu(null);
                onSplitRight();
              }}
            >
              <span className="ctx-item-label"><Columns2 size={12} /> {t('pane.ctxSplitRight')}</span>
              <kbd className="ctx-kbd">⌘D</kbd>
            </button>
          )}
          {onSplitDown && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                setTermCtxMenu(null);
                onSplitDown();
              }}
            >
              <span className="ctx-item-label"><Rows2 size={12} /> {t('pane.ctxSplitDown')}</span>
              <kbd className="ctx-kbd">⌘⇧D</kbd>
            </button>
          )}
          {onParkPane && !isPip && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                setTermCtxMenu(null);
                onParkPane();
              }}
            >
              <span className="ctx-item-label"><Inbox size={12} /> {t('park.parkPane')}</span>
              <kbd className="ctx-kbd">⌃⇧↓</kbd>
            </button>
          )}
          {onFloatPipPane && !isPip && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                setTermCtxMenu(null);
                onFloatPipPane();
              }}
            >
              <span className="ctx-item-label"><PictureInPicture2 size={12} /> {t('park.floatPip')}</span>
              <kbd className="ctx-kbd">⌃⌘P</kbd>
            </button>
          )}
          {(sessionInfo?.cwd || (isSsh && sessionInfo?.hostId && onOpenSftp)) && (
            <div className="ui-ctx-sep" />
          )}
          {sessionInfo?.cwd && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                void clipboardWriteText(sessionInfo.cwd!);
                onNotify?.(`${t('pane.copy')}: ${sessionInfo.cwd}`, 'ok');
                setTermCtxMenu(null);
                termRef.current?.focus();
              }}
            >
              <span className="ctx-item-label">{t('pane.copyCwd')}</span>
            </button>
          )}
          {isSsh && sessionInfo?.hostId && onOpenSftp && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                setTermCtxMenu(null);
                onOpenSftp(sessionInfo.hostId!, sessionId, sessionInfo.cwd);
              }}
            >
              <span className="ctx-item-label"><FolderOpen size={12} /> {t('pane.ctxOpenSftp')}</span>
            </button>
          )}
          {isSsh && sessionInfo?.hostId && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                setTermCtxMenu(null);
                setInlineSftpOpen(false);
                setTimelineOpen(false);
                setLogsOpen(false);
                setTmuxDrawerOpen(true);
              }}
            >
              <span className="ctx-item-label"><Layers size={12} /> {t('tmux.title')}</span>
            </button>
          )}
          {sessionInfo?.tmuxBinding && !isEnded && (
            <button
              type="button"
              className="ui-ctx-item"
              onClick={() => {
                setTermCtxMenu(null);
                const ccId =
                  sessionInfo.tmuxBinding?.controlMode
                    ? sessionInfo.tmuxBinding.controlClientId
                    : null;
                const req = ccId ? tmuxCcDetach(ccId) : tmuxDetachSession(sessionId);
                void req.catch((err) => {
                  onNotify?.(String((err as { detail?: string })?.detail || err), 'danger');
                });
              }}
            >
              <span className="ctx-item-label">
                <Unlink size={12} />{' '}
                {sessionInfo.tmuxBinding.controlMode ? t('tmux.ccDetach') : t('tmux.detach')}
              </span>
            </button>
          )}
        </Drawer>
      )}

      {promptJumpFlash && isTabActive && (
        <div
          key={promptJumpFlash.id}
          className="term-prompt-jump-flash"
          aria-hidden="true"
          style={{
            left: promptJumpFlash.left,
            top: promptJumpFlash.top,
            width: promptJumpFlash.width,
            height: promptJumpFlash.height,
          }}
        >
          <span className="term-prompt-jump-badge">{promptJumpFlash.badge}</span>
        </div>
      )}

      <GhostOverlay
        store={ghostStore}
        visible={!acOpen && !pathAcOpen && isPaneFocused && isTabActive}
        fontFamily={settings.terminal.fontFamily}
        fontSize={settings.terminal.fontSize}
      />

      {acPresence.mounted && retainedAc && retainedAc.items.length > 0 && (
        <AutocompletePopup
          items={retainedAc.items}
          selectedIndex={retainedAc.selectedIndex}
          left={retainedAc.left}
          top={retainedAc.top}
          placeAbove={retainedAc.placeAbove}
          phase={acPresence.phase}
          idPrefix={acIdPrefix}
          listboxId={acListboxId}
          t={t}
          onSelect={acceptAutocomplete}
          onHover={(idx) =>
            setAcState((prev) => {
              if (!prev) return null;
              const next = { ...prev, selectedIndex: idx };
              acStateRef.current = next;
              return next;
            })
          }
        />
      )}

      {pathAcPresence.mounted && retainedPathAc && (
        <PathCompletionPopup
          entries={retainedPathAcFilteredEntries}
          totalMatchedCount={retainedPathAc.baseEntries.length}
          selectedIndex={Math.min(
            retainedPathAc.selectedIndex,
            Math.max(0, retainedPathAcFilteredEntries.length - 1),
          )}
          rawToken={retainedPathAc.snapshot.rawToken}
          rawBasePrefix={retainedPathAc.snapshot.rawBasePrefix}
          filterInput={retainedPathAc.filterInput}
          truncated={retainedPathAc.truncated}
          left={retainedPathAc.left}
          top={retainedPathAc.top}
          placeAbove={retainedPathAc.placeAbove}
          phase={pathAcPresence.phase}
          idPrefix={pathAcIdPrefix}
          listboxId={pathAcListboxId}
          t={t}
          onSelect={acceptPathCompletion}
          onHover={(idx) =>
            setPathAcState((prev) => {
              if (!prev) return null;
              const next = { ...prev, selectedIndex: idx };
              pathAcStateRef.current = next;
              return next;
            })
          }
        />
      )}

      <div className="sr-only" role="status" aria-live="polite" aria-atomic="true">
        {activeCompletionA11y?.announcement ?? ''}
      </div>

      {paneDragGhost && (
        <div
          className="tab-drag-floating-ghost"
          style={{ left: paneDragGhost.x, top: paneDragGhost.y }}
          aria-hidden="true"
        >
          {envTag && envTag !== 'local' && <EnvironmentBadge env={envTag} t={t} />}
          <span>
            {paneDragGhost.overTabbar
              ? `${t('pane.detachToTab')}: ${sessionInfo?.title ?? 'terminal'}`
              : (sessionInfo?.title ?? 'terminal')}
          </span>
        </div>
      )}

      {isDragOver && !draggingTabId && (
        <div className="pane-drop-overlay">
          <Upload size={26} />
          <strong>
            {isSsh && sessionInfo?.hostId ? t('sftp.dropUpload') : t('sftp.dropInsertPath')}
          </strong>
          {isSsh && sessionInfo?.cwd && <code className="mono-xs">{sessionInfo.cwd}</code>}
        </div>
      )}

      {((draggingTabId && onDropTabToSplit) || tabDropPreviewPlacement) && (
        <div
          className="pane-tab-drop-zone"
          style={tabDropPreviewPlacement ? { pointerEvents: 'none' } : undefined}
          onDragOver={(e) => {
            e.preventDefault();
            e.dataTransfer.dropEffect = 'move';
            const rect = e.currentTarget.getBoundingClientRect();
            const rx = (e.clientX - rect.left) / Math.max(1, rect.width);
            const ry = (e.clientY - rect.top) / Math.max(1, rect.height);
            let next: SplitDropPlacement = 'right';
            if (rx < 0.3) next = 'left';
            else if (rx > 0.7) next = 'right';
            else if (ry < 0.3) next = 'top';
            else if (ry > 0.7) next = 'bottom';
            if (next !== tabDropPlacement) setTabDropPlacement(next);
          }}
          onDragLeave={(e) => {
            if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
              setTabDropPlacement(null);
            }
          }}
          onDrop={(e) => {
            e.preventDefault();
            e.stopPropagation();
            const srcId = e.dataTransfer.getData('application/x-flip-tab') || draggingTabId;
            const placement = tabDropPlacement ?? 'right';
            setTabDropPlacement(null);
            if (srcId && onDropTabToSplit) {
              onDropTabToSplit(srcId, paneId, placement);
            }
          }}
        >
          {(tabDropPreviewPlacement ?? tabDropPlacement) && (() => {
            const activePlacement = (tabDropPreviewPlacement ?? tabDropPlacement)!;
            return (
              <div className={`pane-split-ghost is-${activePlacement}`}>
                <span>
                  {activePlacement === 'left'
                    ? t('split.dropLeft')
                    : activePlacement === 'right'
                      ? t('split.dropRight')
                      : activePlacement === 'top'
                        ? t('split.dropTop')
                        : t('split.dropBottom')}
                </span>
              </div>
            );
          })()}
        </div>
      )}

      {linkHoverPresence.mounted && retainedLinkHover && (
        <Suspense fallback={null}>
          <TerminalLinkHoverCapsule
            hover={retainedLinkHover}
            phase={linkHoverPresence.phase}
            t={t}
          />
        </Suspense>
      )}

      {linkPopoverPresence.mounted && retainedLinkPopover && (
        <Suspense fallback={null}>
          <TerminalLinkPopover
            open={Boolean(linkPopover)}
            phase={linkPopoverPresence.phase}
            data={retainedLinkPopover}
            isSsh={isSsh}
            privateMode={Boolean(sessionInfo?.privateMode)}
            protectionMode={protectionMode}
            canCd={canSafeCdNow()}
            t={t}
            onClose={() => {
              linkStatSeqRef.current += 1;
              setLinkPopover(null);
            }}
            onOpenBrowser={(url) => {
              void openExternalUrl(url).catch((err) => {
                onNotifyRef.current?.((err as FlipErrorPayload)?.detail || String(err), 'danger');
              });
            }}
            onForwardAndOpen={handleLinkForwardAndOpen}
            onCopyText={(text) => {
              void clipboardWriteText(text);
              onNotifyRef.current?.(t('link.copied'), 'ok');
            }}
            onPreviewReadOnly={(resolvedPath, line, col) => {
              setLinkPreviewModal({
                mode: isSsh ? 'session-preview' : 'local-preview',
                path: resolvedPath,
                line,
                col,
              });
            }}
            onPreviewMedia={(resolvedPath, kind, sizeBytes) => {
              setMediaPreviewModal({
                path: resolvedPath,
                kind,
                expectedSizeBytes: sizeBytes ?? null,
              });
            }}
            onPreviewAndEdit={(resolvedPath, line) => {
              const clean = resolvedPath.replace(/\/+$/, '');
              const idx = clean.lastIndexOf('/');
              const parentDir = idx <= 0 ? '/' : clean.slice(0, idx);
              const fileName = idx <= 0 ? clean.replace(/^\//, '') : clean.slice(idx + 1);
              setTimelineOpen(false);
              setLogsOpen(false);
              setTmuxDrawerOpen(false);
              setInlineSftpNav((prev) => ({
                navSeq: prev.navSeq + 1,
                targetPath: parentDir,
                highlightFileName: fileName,
                initialEditPath: resolvedPath,
                initialEditLine: line ?? null,
              }));
              setInlineSftpOpen(true);
            }}
            onLocateInSftp={(targetDir, highlightFileName) => {
              setTimelineOpen(false);
              setLogsOpen(false);
              setTmuxDrawerOpen(false);
              setInlineSftpNav((prev) => ({
                navSeq: prev.navSeq + 1,
                targetPath: targetDir,
                highlightFileName: highlightFileName ?? null,
                initialEditPath: null,
                initialEditLine: null,
              }));
              setInlineSftpOpen(true);
            }}
            onDownloadRemote={handleLinkDownloadRemote}
            onCdDirectory={(resolvedPath) => {
              void sendTerminalCd(sessionId, resolvedPath).catch((err) => {
                onNotifyRef.current?.((err as FlipErrorPayload)?.detail || String(err), 'warn');
              });
              termRef.current?.focus();
            }}
            onRevealLocal={(resolvedPath) => {
              void revealInFinder(resolvedPath).catch((err) => {
                onNotifyRef.current?.((err as FlipErrorPayload)?.detail || String(err), 'danger');
              });
            }}
            onOpenLocalSafe={(resolvedPath) => {
              void openLocalFileSafe(resolvedPath).catch((err) => {
                onNotifyRef.current?.((err as FlipErrorPayload)?.detail || String(err), 'warn');
              });
            }}
          />
        </Suspense>
      )}

      {linkPreviewModal && (
        <Suspense fallback={null}>
          <SftpEditorModal
            mode={linkPreviewModal.mode}
            sessionId={sessionId}
            remotePath={linkPreviewModal.path}
            readOnly={true}
            initialLine={linkPreviewModal.line ?? null}
            initialCol={linkPreviewModal.col ?? null}
            protectionMode={protectionMode}
            t={t}
            onClose={() => setLinkPreviewModal(null)}
          />
        </Suspense>
      )}

      {mediaPreviewModal && (
        <Suspense fallback={null}>
          <MediaPreviewModal
            sessionId={sessionId}
            path={mediaPreviewModal.path}
            initialMediaKind={mediaPreviewModal.kind}
            isSsh={isSsh}
            privateMode={Boolean(sessionInfo?.privateMode)}
            expectedSizeBytes={mediaPreviewModal.expectedSizeBytes ?? null}
            t={t}
            onClose={() => {
              setMediaPreviewModal(null);
              termRef.current?.focus();
            }}
            onCopyPath={(resolvedPath) => {
              void clipboardWriteText(resolvedPath);
              onNotifyRef.current?.(t('link.copied'), 'ok');
            }}
            onRevealLocal={
              !isSsh
                ? (resolvedPath) => {
                    void revealInFinder(resolvedPath).catch((err) => {
                      onNotifyRef.current?.((err as FlipErrorPayload)?.detail || String(err), 'danger');
                    });
                  }
                : undefined
            }
            onOpenLocalSafe={
              !isSsh
                ? (resolvedPath) => {
                    void openLocalFileSafe(resolvedPath).catch((err) => {
                      onNotifyRef.current?.((err as FlipErrorPayload)?.detail || String(err), 'warn');
                    });
                  }
                : undefined
            }
            onLocateInSftp={
              isSsh
                ? (targetDir, highlightFileName) => {
                    setTimelineOpen(false);
                    setLogsOpen(false);
                    setTmuxDrawerOpen(false);
                    setInlineSftpNav((prev) => ({
                      navSeq: prev.navSeq + 1,
                      targetPath: targetDir,
                      highlightFileName: highlightFileName ?? null,
                      initialEditPath: null,
                      initialEditLine: null,
                    }));
                    setInlineSftpOpen(true);
                  }
                : undefined
            }
            onDownloadRemote={isSsh ? handleLinkDownloadRemote : undefined}
            onViewSvgSource={(resolvedPath) => {
              setLinkPreviewModal({
                mode: isSsh ? 'session-preview' : 'local-preview',
                path: resolvedPath,
              });
            }}
          />
        </Suspense>
      )}

      {inlineSftpPresence.mounted && isSsh && sessionInfo?.hostId && (
        <Suspense fallback={null}>
          <InlineSftpDrawer
            hostId={sessionInfo.hostId}
            sessionId={sessionId}
            remoteCwd={sessionInfo.cwd}
            targetPath={inlineSftpNav.targetPath}
            highlightFileName={inlineSftpNav.highlightFileName}
            initialEditPath={inlineSftpNav.initialEditPath}
            initialEditLine={inlineSftpNav.initialEditLine}
            navSeq={inlineSftpNav.navSeq}
            protectionMode={protectionMode}
            phase={inlineSftpPresence.phase}
            t={t}
            onPopOutFull={() => {
              setInlineSftpOpen(false);
              onOpenSftp?.(sessionInfo.hostId!, sessionId, sessionInfo.cwd);
            }}
            onNotify={onNotify}
            onClose={() => {
              setInlineSftpOpen(false);
              setInlineSftpNav((prev) => ({
                navSeq: prev.navSeq,
                targetPath: null,
                highlightFileName: null,
                initialEditPath: null,
                initialEditLine: null,
              }));
            }}
          />
        </Suspense>
      )}

      {tmuxDrawerPresence.mounted && (sessionInfo?.hostId || pendingTmuxRestore?.hostId) && (
        <Suspense fallback={null}>
          <TmuxDrawer
            mode="drawer"
            hostId={(sessionInfo?.hostId ?? pendingTmuxRestore?.hostId)!}
            hostLabel={sessionInfo?.title ?? pendingTmuxRestore?.hostLabel ?? undefined}
            sourceSessionId={
              isSsh &&
              sessionInfo?.hostId &&
              sessionInfo.state === 'running' &&
              !sessionInfo.tmuxBinding?.controlMode
                ? sessionId
                : null
            }
            sourcePrivateMode={Boolean(sessionInfo?.privateMode)}
            socketName={sessionInfo?.tmuxBinding?.socketName ?? pendingTmuxRestore?.socketName ?? null}
            phase={tmuxDrawerPresence.phase}
            t={t}
            isZh={settings.appearance.language !== 'en'}
            onAttachSession={(hid, attach, opts) => {
              setTmuxDrawerOpen(false);
              onOpenTmuxAttach?.(hid, attach, opts);
            }}
            onFocusExistingSession={(sid) => {
              setTmuxDrawerOpen(false);
              onFocusExistingSession?.(sid);
            }}
            onNotify={onNotify}
            onClose={() => setTmuxDrawerOpen(false)}
          />
        </Suspense>
      )}

      {timelinePresence.mounted && (
        <Drawer
          open={timelineOpen}
          externalPhase={timelinePresence.phase}
          onClose={() => {
            setTimelineOpen(false);
            setCompareMode(false);
            setCompareBlockIds([]);
          }}
          modal={false}
          ariaLabel={t('pane.timeline')}
          className="pane-blocks-drawer anim-drawer"
        >
          <div className="conn-log-header" style={{ gap: 6, flexWrap: 'wrap' }}>
            <strong>
              {t('pane.timeline')} — {sessionInfo?.title} ({effectiveBlocks.length})
            </strong>
            <div style={{ display: 'flex', alignItems: 'center', gap: 4, marginLeft: 'auto' }}>
              <button
                type="button"
                className={drawerFilterMode === 'all' ? 'btn-primary btn-xs' : 'btn-ghost btn-xs'}
                onClick={() => setDrawerFilterMode('all')}
              >
                {t('block.filterAll')} ({effectiveBlocks.length})
              </button>
              <button
                type="button"
                className={drawerFilterMode === 'lens' ? 'btn-primary btn-xs' : 'btn-ghost btn-xs'}
                onClick={() => setDrawerFilterMode('lens')}
              >
                <Table2 size={11} />
                {t('block.filterLens')} ({lensBlocksCount})
              </button>
              <button
                type="button"
                className={drawerFilterMode === 'failed' ? 'btn-primary btn-xs' : 'btn-ghost btn-xs'}
                onClick={() => setDrawerFilterMode('failed')}
              >
                {t('block.filterFailed')} ({failedBlocksCount})
              </button>
              <button
                type="button"
                className={compareMode ? 'btn-primary btn-xs' : 'btn-secondary btn-xs'}
                onClick={() => {
                  setCompareMode((v) => !v);
                  setCompareBlockIds([]);
                }}
              >
                <GitCompare size={11} />
                {compareMode ? t('block.compareExit') : t('block.compareToggle')}
              </button>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => {
                  setTimelineOpen(false);
                  setCompareMode(false);
                  setCompareBlockIds([]);
                }}
              >
                <X size={13} />
              </button>
            </div>
          </div>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 6,
              padding: '5px 10px',
              borderBottom: '1px solid var(--ui-border)',
            }}
          >
            <input
              style={{ flex: 1, height: 24, fontSize: 11.5 }}
              placeholder={t('block.filterPlaceholder')}
              value={drawerSearch}
              onChange={(e) => setDrawerSearch(e.target.value)}
            />
            {compareMode && (
              <span className="muted-text" style={{ fontSize: 11 }}>
                {t('block.comparePickHint')} ({compareBlockIds.length}/2)
              </span>
            )}
          </div>
          <div className="conn-log-list" role="list">
            {filteredDrawerBlocks.length === 0 ? (
              <div className="muted-text">{t('pane.timelineEmpty')}</div>
            ) : (
              filteredDrawerBlocks.map((blk) => {
                const isPreviewOpen = Boolean(previewedBlockIds[blk.id]);
                const isExpandedFull = Boolean(expandedFullBlockIds[blk.id]);
                const compareIdx = compareBlockIds.indexOf(blk.id);
                const resolvedMeta = resolvedBlockOutputs[blk.id];
                const outputMeta = isPreviewOpen
                  ? (resolvedMeta ?? { ...extractBlockOutputWithMeta(blk.id), exact: false, truncated: Boolean(blk.outputTruncated) })
                  : null;
                const foldedPreview =
                  outputMeta && !outputMeta.evicted
                    ? formatFoldedBlockPreview(outputMeta.text)
                    : null;
                const toggleCompareBlock = () => {
                  if (!compareMode) return;
                  setCompareBlockIds((prev) => {
                    if (prev.includes(blk.id)) return prev.filter((id) => id !== blk.id);
                    if (prev.length >= 2) return [prev[1], blk.id];
                    return [...prev, blk.id];
                  });
                };
                return (
                  <div
                    key={blk.id}
                    role="listitem"
                    tabIndex={0}
                    className="timeline-row"
                    style={
                      compareIdx >= 0
                        ? {
                            borderColor: 'var(--ui-accent)',
                            background: 'color-mix(in srgb, var(--ui-accent) 10%, transparent)',
                          }
                        : undefined
                    }
                    onClick={toggleCompareBlock}
                    onKeyDown={(e) => {
                      if (e.target !== e.currentTarget || ignoreRowKey(e.nativeEvent)) return;
                      if (e.key === 'Enter' || e.key === ' ') {
                        if (!compareMode) return;
                        e.preventDefault();
                        toggleCompareBlock();
                      }
                    }}
                  >
                    <div className="timeline-top">
                      {compareMode && (
                        <span
                          className="mini-tag"
                          style={{
                            minWidth: 18,
                            textAlign: 'center',
                            background: compareIdx >= 0 ? 'var(--ui-accent)' : undefined,
                            color: compareIdx >= 0 ? '#fff' : undefined,
                          }}
                        >
                          {compareIdx === 0 ? 'A' : compareIdx === 1 ? 'B' : '·'}
                        </span>
                      )}
                      <span
                        className={`exit-pill ${blk.exitCode === null ? 'exit-running' : blk.exitCode === 0 ? 'exit-ok' : 'exit-err'}`}
                      >
                        {blk.exitCode === null ? '…' : blk.exitCode}
                      </span>
                      <code className="timeline-cmd" title={blk.command || ''}>
                        {blk.command || '(empty)'}
                      </code>
                      {blk.lensKind && (
                        <span
                          className={`lens-pill ${(blk.lensAnomalyCount ?? 0) > 0 ? 'has-anomaly' : ''}`}
                          title={getLensDisplayTitle(blk.lensKind)}
                        >
                          <Table2 size={10} />
                          {getLensShortLabel(blk.lensKind)}
                          {blk.lensRowCount !== null && blk.lensRowCount !== undefined
                            ? ` · ${blk.lensRowCount}`
                            : ''}
                          {(blk.lensAnomalyCount ?? 0) > 0 ? ` · ${blk.lensAnomalyCount}!` : ''}
                        </span>
                      )}
                      <span className="muted-text timeline-dur tabular-nums">
                        {blk.durationMs >= 1000
                          ? `${(blk.durationMs / 1000).toFixed(1)}s`
                          : `${blk.durationMs}ms`}
                      </span>
                    </div>
                    <div className="timeline-bottom">
                      <span className="muted-text timeline-cwd" title={blk.cwd || ''}>
                        {blk.cwd ? formatCompactPath(blk.cwd, 26) : ''}
                      </span>
                      {!blk.secretFiltered && blk.command && (
                        <div className="timeline-actions" onClick={(e) => e.stopPropagation()}>
                          {blk.lensKind ? (
                            <button
                              type="button"
                              className="btn-primary btn-xs"
                              onClick={() => openLensCard(blk.id)}
                            >
                              <Table2 size={11} />
                              {t('block.lensInspect')}
                            </button>
                          ) : blk.hasCapturedOutput && blk.exitCode !== null ? (
                            <button
                              type="button"
                              className="btn-ghost btn-xs"
                              onClick={() => openLensCard(blk.id)}
                            >
                              <Table2 size={11} />
                              {t('block.richInspect')}
                            </button>
                          ) : null}
                          <button
                            type="button"
                            className="btn-ghost btn-xs"
                            onClick={() => {
                              const nextOpen = !previewedBlockIds[blk.id];
                              setPreviewedBlockIds((prev) => ({
                                ...prev,
                                [blk.id]: nextOpen,
                              }));
                              if (nextOpen && !resolvedBlockOutputs[blk.id]) {
                                void resolveBlockOutputAsync(blk.id);
                              }
                            }}
                          >
                            {isPreviewOpen ? t('block.hideOutput') : t('block.previewOutput')}
                          </button>
                          {blk.exitCode !== null && (onFaultHandoff || onExplainError) && (
                            <button
                              type="button"
                              className="btn-ghost btn-xs"
                              onClick={() => void handleBlockFaultHandoff(blk.id, blk)}
                            >
                              <Sparkles size={11} />
                              {blk.exitCode !== 0 ? t('block.aiExplain') : t('ai.handoffBtn')}
                            </button>
                          )}
                          {blk.exitCode !== null && (
                            <button
                              type="button"
                              className="btn-ghost btn-xs"
                              title={t('ai.copyFaultContext')}
                              onClick={() => void handleCopyBlockFaultContext(blk.id)}
                            >
                              <Copy size={11} />
                              {t('ai.copyFaultContext')}
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn-ghost btn-xs"
                            onClick={() => void handleOpenSaveBlockAsSnippet(blk)}
                          >
                            <BookmarkPlus size={11} />
                            {t('block.saveSnippet')}
                          </button>
                          <button
                            type="button"
                            className="btn-ghost btn-xs"
                            onClick={() => {
                              void clipboardWriteText(blk.command);
                              onNotify?.(`${t('pane.copy')}: ${blk.command.slice(0, 42)}`, 'ok');
                            }}
                          >
                            {t('pane.copy')}
                          </button>
                          <button
                            type="button"
                            className="btn-ghost btn-xs"
                            onClick={() => {
                              void resolveBlockOutputAsync(blk.id).then((res) => {
                                const out = !res.evicted ? res.text : extractBlockOutput(blk.id);
                                void clipboardWriteText(out || blk.command);
                                onNotify?.(t('block.copyOutput'), 'ok');
                              });
                            }}
                          >
                            {t('block.copyOutput')}
                          </button>
                          <button
                            type="button"
                            className="btn-ghost btn-xs"
                            title={t('block.exportOutput')}
                            onClick={() => {
                              void resolveBlockOutputAsync(blk.id).then((res) => {
                                const out = (!res.evicted ? res.text : extractBlockOutput(blk.id)) || blk.command;
                                const dest = `~/Downloads/flip-block-${blk.id.slice(0, 8)}.txt`;
                                void exportTextFile(dest, `# ${blk.command}\n\n${out}\n`)
                                  .then((n) => onNotify?.(`Saved ${dest} (${n} B)`, 'ok'))
                                  .catch((e) => onNotify?.(String(e), 'danger'));
                              });
                            }}
                          >
                            <Download size={11} />
                          </button>
                          <button
                            type="button"
                            className="btn-secondary btn-xs"
                            onClick={() => {
                              void dispatchAutomatedInput(
                                [sessionId],
                                `${blk.command}\n`,
                                'block_rerun',
                              ).catch((err) => {
                                const code = (err as { code?: string })?.code;
                                const msg =
                                  code === 'HOST_STRICT_READONLY_DENIED'
                                    ? t('protect.blockedStrict')
                                    : code === 'HOST_PROTECTED_DENIED'
                                      ? t('protect.blockedGuarded')
                                      : (err as { detail?: string })?.detail || String(err);
                                onNotify?.(msg, 'warn');
                              });
                              termRef.current?.focus();
                            }}
                          >
                            {t('pane.rerun')}
                          </button>
                        </div>
                      )}
                    </div>
                    {isPreviewOpen && (
                      <div
                        style={{
                          marginTop: 6,
                          padding: '6px 8px',
                          borderRadius: 6,
                          background: 'var(--ui-bg)',
                          border: '1px solid var(--ui-border)',
                        }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        {outputMeta?.evicted ? (
                          <div className="muted-text" style={{ fontSize: 11 }}>
                            {t('block.outputEvicted')}
                          </div>
                        ) : (
                          <>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 4 }}>
                              <span className="mini-tag">
                                {outputMeta?.exact
                                  ? t('block.lensExactCapture')
                                  : t('block.lensScrollbackFallback')}
                              </span>
                              {outputMeta?.truncated && (
                                <span className="cluster-badge tone-warn" style={{ fontSize: 10 }}>
                                  Truncated (256 KiB)
                                </span>
                              )}
                            </div>
                            <pre
                              className="mono-xs"
                              style={{
                                margin: 0,
                                whiteSpace: 'pre-wrap',
                                wordBreak: 'break-word',
                                maxHeight: isExpandedFull ? 280 : 140,
                                overflowY: 'auto',
                                fontSize: 11,
                              }}
                            >
                              {isExpandedFull
                                ? outputMeta?.text || '(empty)'
                                : foldedPreview?.previewText || '(empty)'}
                            </pre>
                            {foldedPreview?.folded && (
                              <button
                                type="button"
                                className="btn-ghost btn-xs"
                                style={{ marginTop: 4 }}
                                onClick={() =>
                                  setExpandedFullBlockIds((prev) => ({
                                    ...prev,
                                    [blk.id]: !prev[blk.id],
                                  }))
                                }
                              >
                                {isExpandedFull
                                  ? t('block.collapseOutput')
                                  : `${t('block.expandAll')} (${foldedPreview.totalLines})`}
                              </button>
                            )}
                          </>
                        )}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </Drawer>
      )}

      {lensCardPresence.mounted && retainedLensCardBlockId && (
        <Suspense fallback={null}>
          <CommandLensCard
            open={Boolean(lensCardBlockId)}
            phase={lensCardPresence.phase}
            sessionId={sessionId}
            detail={retainedLensCardDetail}
            loading={lensCardLoading}
            fallbackRawText={extractBlockOutputWithMeta(retainedLensCardBlockId).text}
            t={t}
            onNotify={onNotify}
            onFaultHandoff={
              onFaultHandoff || onExplainError
                ? (blockId) => void handleBlockFaultHandoff(blockId, retainedLensCardDetail?.block)
                : undefined
            }
            onCopyFaultContext={(blockId) => void handleCopyBlockFaultContext(blockId)}
            onClose={() => {
              setLensCardBlockId(null);
              setLensCardDetail(null);
            }}
          />
        </Suspense>
      )}

      {latestCompletedLensBlock &&
        !latestCompletedFailedBlock &&
        !timelineOpen &&
        !logsOpen &&
        !inlineSftpOpen &&
        !lensCardBlockId && (
          <div
            onMouseDown={(e) => e.stopPropagation()}
            style={{
              position: 'absolute',
              right: 12,
              bottom: showStatusBar ? 34 : 10,
              zIndex: 18,
              display: 'flex',
              alignItems: 'center',
              gap: 6,
              padding: '5px 8px',
              borderRadius: 8,
              background: 'var(--ui-surface)',
              border: `1px solid ${(latestCompletedLensBlock.lensAnomalyCount ?? 0) > 0 ? 'color-mix(in srgb, var(--ui-warn) 55%, var(--ui-border))' : 'color-mix(in srgb, var(--ui-accent) 45%, var(--ui-border))'}`,
              boxShadow: '0 6px 18px rgba(0,0,0,0.28)',
              maxWidth: 'min(92%, 620px)',
              fontSize: 11.5,
            }}
          >
            <Table2 size={13} style={{ color: 'var(--ui-accent)', flexShrink: 0 }} />
            <strong style={{ whiteSpace: 'nowrap' }}>
              {getLensDisplayTitle(latestCompletedLensBlock.lensKind!)}
            </strong>
            {latestCompletedLensBlock.lensRowCount !== null &&
              latestCompletedLensBlock.lensRowCount !== undefined && (
                <span className="mini-tag" style={{ whiteSpace: 'nowrap' }}>
                  {latestCompletedLensBlock.lensRowCount} {t('block.lensRows')}
                </span>
              )}
            {(latestCompletedLensBlock.lensAnomalyCount ?? 0) > 0 && (
              <span className="cluster-badge tone-warn" style={{ whiteSpace: 'nowrap' }}>
                <AlertTriangle size={11} />
                {latestCompletedLensBlock.lensAnomalyCount} {t('block.lensAnomalies')}
              </span>
            )}
            <button
              type="button"
              className="btn-primary btn-xs"
              onClick={() => openLensCard(latestCompletedLensBlock.id)}
            >
              {t('block.lensInspect')}
            </button>
            <button
              type="button"
              className="icon-btn btn-compact"
              onClick={() => setDismissedLensBlockId(latestCompletedLensBlock.id)}
            >
              <X size={11} />
            </button>
          </div>
        )}

      {latestCompletedFailedBlock && !timelineOpen && !logsOpen && !inlineSftpOpen && !lensCardBlockId && (
        <div
          onMouseDown={(e) => e.stopPropagation()}
          style={{
            position: 'absolute',
            right: 12,
            bottom: showStatusBar ? 34 : 10,
            zIndex: 18,
            display: 'flex',
            alignItems: 'center',
            gap: 6,
            padding: '5px 8px',
            borderRadius: 8,
            background: 'var(--ui-surface)',
            border: '1px solid color-mix(in srgb, var(--ui-danger) 50%, var(--ui-border))',
            boxShadow: '0 6px 18px rgba(0,0,0,0.28)',
            maxWidth: 'min(92%, 620px)',
            fontSize: 11.5,
          }}
        >
          <span className="exit-pill exit-err">exit {latestCompletedFailedBlock.exitCode}</span>
          <code
            className="mono-xs truncate"
            style={{ maxWidth: 180 }}
            title={latestCompletedFailedBlock.command}
          >
            {latestCompletedFailedBlock.command}
          </code>
          {(onFaultHandoff || onExplainError) && (
            <button
              type="button"
              className="btn-primary btn-xs"
              onClick={() =>
                void handleBlockFaultHandoff(
                  latestCompletedFailedBlock.id,
                  latestCompletedFailedBlock,
                )
              }
            >
              <Sparkles size={11} />
              {t('block.aiExplain')}
            </button>
          )}
          <button
            type="button"
            className="btn-secondary btn-xs"
            onClick={() => void handleCopyBlockFaultContext(latestCompletedFailedBlock.id)}
          >
            <Copy size={11} />
            {t('ai.copyFaultContext')}
          </button>
          <button
            type="button"
            className="btn-ghost btn-xs"
            onClick={() => void handleOpenSaveBlockAsSnippet(latestCompletedFailedBlock)}
          >
            <BookmarkPlus size={11} />
            {t('block.saveSnippet')}
          </button>
          <button
            type="button"
            className="icon-btn btn-compact"
            onClick={() => setDismissedFailedBlockId(latestCompletedFailedBlock.id)}
          >
            <X size={11} />
          </button>
        </div>
      )}

      {comparePair && (
        <Dialog
          open
          onClose={() => setCompareBlockIds([])}
          ariaLabel={t('block.compareDiffTitle')}
          cardClassName="modal-card"
          cardStyle={{ width: 'min(860px, 92vw)', maxHeight: '82vh', display: 'flex', flexDirection: 'column' }}
        >
            <div className="modal-header">
              <strong>{t('block.compareDiffTitle')}</strong>
              <button
                type="button"
                className="icon-btn"
                onClick={() => setCompareBlockIds([])}
              >
                <X size={14} />
              </button>
            </div>
            <div
              className="modal-body"
              style={{ display: 'flex', flexDirection: 'column', gap: 8, overflow: 'hidden' }}
            >
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, fontSize: 11.5 }}>
                <div className="info-card" style={{ padding: '6px 8px' }}>
                  <div>
                    <strong>A</strong>{' '}
                    <span className={`exit-pill ${comparePair.blkA.exitCode === 0 ? 'exit-ok' : 'exit-err'}`}>
                      exit {comparePair.blkA.exitCode ?? '…'}
                    </span>{' '}
                    <span className="muted-text">{comparePair.blkA.durationMs}ms</span>
                  </div>
                  <code className="mono-xs truncate" style={{ display: 'block', marginTop: 3 }}>
                    {comparePair.blkA.command}
                  </code>
                </div>
                <div className="info-card" style={{ padding: '6px 8px' }}>
                  <div>
                    <strong>B</strong>{' '}
                    <span className={`exit-pill ${comparePair.blkB.exitCode === 0 ? 'exit-ok' : 'exit-err'}`}>
                      exit {comparePair.blkB.exitCode ?? '…'}
                    </span>{' '}
                    <span className="muted-text">{comparePair.blkB.durationMs}ms</span>
                  </div>
                  <code className="mono-xs truncate" style={{ display: 'block', marginTop: 3 }}>
                    {comparePair.blkB.command}
                  </code>
                </div>
              </div>
              <div style={{ display: 'flex', gap: 10, fontSize: 11.5 }}>
                <span style={{ color: 'var(--ui-ok)' }}>+{comparePair.diff.added}</span>
                <span style={{ color: 'var(--ui-danger)' }}>-{comparePair.diff.removed}</span>
                <span className="muted-text">{comparePair.diff.unchanged} unchanged</span>
                {comparePair.diff.truncated && (
                  <span style={{ color: 'var(--ui-warn)' }}>{t('block.compareTruncated')}</span>
                )}
                {(comparePair.outA.evicted || comparePair.outB.evicted) && (
                  <span style={{ color: 'var(--ui-warn)' }}>{t('block.outputEvicted')}</span>
                )}
              </div>
              <div
                className="mono-xs"
                style={{
                  flex: 1,
                  overflowY: 'auto',
                  background: 'var(--ui-bg)',
                  border: '1px solid var(--ui-border)',
                  borderRadius: 6,
                  padding: '6px 0',
                  fontSize: 11.5,
                }}
              >
                {comparePair.diff.added === 0 && comparePair.diff.removed === 0 ? (
                  <div className="muted-text" style={{ padding: '8px 12px' }}>
                    {t('block.compareIdentical')}
                  </div>
                ) : (
                  comparePair.diff.lines.map((ln, idx) => (
                    <div
                      key={idx}
                      style={{
                        padding: '1px 10px',
                        whiteSpace: 'pre-wrap',
                        wordBreak: 'break-word',
                        background:
                          ln.kind === 'add'
                            ? 'color-mix(in srgb, var(--ui-ok) 14%, transparent)'
                            : ln.kind === 'del'
                              ? 'color-mix(in srgb, var(--ui-danger) 14%, transparent)'
                              : 'transparent',
                        color:
                          ln.kind === 'add'
                            ? 'var(--ui-ok)'
                            : ln.kind === 'del'
                              ? 'var(--ui-danger)'
                              : 'var(--ui-text-muted)',
                      }}
                    >
                      <span style={{ display: 'inline-block', width: 14, userSelect: 'none' }}>
                        {ln.kind === 'add' ? '+' : ln.kind === 'del' ? '-' : ' '}
                      </span>
                      {ln.text}
                    </div>
                  ))
                )}
              </div>
            </div>
        </Dialog>
      )}

      {saveSnippetDraft && (
        <Dialog
          open
          onClose={() => setSaveSnippetDraft(null)}
          ariaLabel={t('block.saveSnippetTitle')}
          cardClassName="modal-card modal-sm"
        >
          <form
            style={{ display: 'contents' }}
            onSubmit={(e) => void handleConfirmSaveBlockSnippet(e)}
          >
            <div className="modal-header">
              <strong>{t('block.saveSnippetTitle')}</strong>
              <button
                type="button"
                className="icon-btn"
                onClick={() => setSaveSnippetDraft(null)}
              >
                <X size={14} />
              </button>
            </div>
            <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {saveSnippetDraft.secretRules.length > 0 && (
                <div className="danger-box" style={{ display: 'flex', gap: 8, alignItems: 'flex-start', fontSize: 12 }}>
                  <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: 2 }} />
                  <div>
                    <div>{t('block.saveSnippetSecretBlocked')}</div>
                    <div className="mono-xs" style={{ marginTop: 4, opacity: 0.85 }}>
                      Rules: {saveSnippetDraft.secretRules.join(', ')}
                    </div>
                  </div>
                </div>
              )}
              <label className="form-row">
                <span>{t('block.saveSnippetName')}</span>
                <input
                  required
                  value={saveSnippetDraft.label}
                  onChange={(e) =>
                    setSaveSnippetDraft((cur) => (cur ? { ...cur, label: e.target.value } : null))
                  }
                />
              </label>
              <label className="form-row">
                <span>{t('block.saveSnippetScript')}</span>
                <textarea
                  rows={3}
                  required
                  className="mono-xs"
                  value={saveSnippetDraft.script}
                  onChange={(e) => {
                    const nextScript = e.target.value;
                    setSaveSnippetDraft((cur) =>
                      cur ? { ...cur, script: nextScript, secretRules: [] } : null,
                    );
                  }}
                />
              </label>
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn-ghost"
                onClick={() => setSaveSnippetDraft(null)}
              >
                {t('sftp.cancel')}
              </button>
              <button
                type="submit"
                className="btn-primary"
                disabled={
                  saveSnippetDraft.checking ||
                  saveSnippetDraft.saving ||
                  saveSnippetDraft.secretRules.length > 0
                }
              >
                {t('block.saveSnippet')}
              </button>
            </div>
          </form>
        </Dialog>
      )}

      {logsDrawerPresence.mounted && isSsh && (
        <Drawer
          open={logsOpen && isSsh}
          externalPhase={logsDrawerPresence.phase}
          onClose={() => setLogsOpen(false)}
          modal={false}
          ariaLabel={t('pane.logs')}
          className="pane-blocks-drawer anim-drawer"
        >
          <div className="conn-log-header">
            <strong>
              {t('pane.logs')} — {sessionInfo?.title}
            </strong>
            <div className="pane-ended-actions">
              <button type="button" className="btn-ghost btn-xs" onClick={copyLogsAndError}>
                {t('pane.copyDetails')}
              </button>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => setLogsOpen(false)}
              >
                <X size={13} />
              </button>
            </div>
          </div>
          <div className="conn-log-list">
            {connectionLogs.map((entry, i) => (
              <div key={i} className={`conn-log-row level-${entry.level}`}>
                <span className="conn-log-stage">{entry.stage}</span>
                <span className="conn-log-msg">{entry.message}</span>
              </div>
            ))}
          </div>
        </Drawer>
      )}

      {isEnded && (
        <div className="pane-ended-bar">
          <span className="pane-ended-text">
            {sessionState === 'failed'
              ? `[${sessionInfo?.errorPayload?.code ?? 'FAILED'} · ${sessionInfo?.errorPayload?.stage ?? ''}] ${sessionInfo?.error ?? t('pane.failed')}`
              : sessionInfo?.tmuxBinding
                ? sessionInfo.tmuxBinding.postExitState === 'detached_alive'
                  ? `${t('tmux.detachedAliveBanner')} (${sessionInfo.tmuxBinding.sessionName})`
                  : sessionInfo.tmuxBinding.postExitState === 'session_ended'
                    ? `${t('tmux.sessionEndedBanner')} (${sessionInfo.tmuxBinding.sessionName})`
                    : `${t('tmux.postExitUnknownBanner')} (${sessionInfo.tmuxBinding.sessionName})`
                : `${t('pane.exited')} (code ${sessionInfo?.exitCode ?? 0})`}
          </span>
          <div className="pane-ended-actions">
            {isSsh && (
              <>
                <button type="button" className="btn-ghost btn-xs" onClick={() => setLogsOpen((v) => !v)}>
                  {t('pane.logs')}
                </button>
                <button type="button" className="btn-ghost btn-xs" onClick={copyLogsAndError}>
                  {t('pane.copyDetails')}
                </button>
                {sessionInfo?.tmuxBinding && sessionInfo.hostId && (
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    onClick={() => setTmuxDrawerOpen(true)}
                  >
                    {t('tmux.manageTmux')}
                  </button>
                )}
                {(!sessionInfo?.tmuxBinding ||
                  sessionInfo.tmuxBinding.postExitState !== 'session_ended') && (
                  <button
                    type="button"
                    className="btn-primary btn-xs"
                    onClick={() => onReconnectSsh(sessionId)}
                  >
                    {sessionInfo?.tmuxBinding ? t('tmux.reattach') : t('pane.reconnect')}
                  </button>
                )}
              </>
            )}
            {!isSsh && (
              <button type="button" className="btn-primary btn-xs" onClick={() => onReopenPane(paneId)}>
                {t('pane.reopen')}
              </button>
            )}
            <button type="button" className="btn-ghost btn-xs" onClick={() => onClosePane(paneId)}>
              {t('pane.closePane')}
            </button>
          </div>
        </div>
      )}

      {showStatusBar && (
        <footer className="terminal-statusbar" onMouseDown={(e) => e.stopPropagation()}>
          <div className="statusbar-group">
            <button
              type="button"
              className="statusbar-btn statusbar-cwd"
              title={sessionInfo?.cwd ? `${t('pane.copyCwd')}: ${sessionInfo.cwd}` : sessionInfo?.title}
              onClick={() => {
                if (sessionInfo?.cwd) {
                  void clipboardWriteText(sessionInfo.cwd);
                  onNotify?.(`${t('pane.copy')}: ${sessionInfo.cwd}`, 'ok');
                }
              }}
            >
              <span className={`status-dot status-${sessionState}`} />
              {envTag && envTag !== 'local' && <EnvironmentBadge env={envTag} t={t} />}
              <span>
                {sessionInfo?.cwd
                  ? formatCompactPath(sessionInfo.cwd, 34)
                  : sessionInfo?.shell || sessionInfo?.title || 'shell'}
              </span>
            </button>
            {sessionInfo?.kind === 'mosh' && (
              <>
                <span className="statusbar-sep" />
                <span className="statusbar-meta" style={{ color: 'var(--ui-ok)', opacity: 1 }}>
                  MOSH
                </span>
              </>
            )}
            {sessionInfo?.kind === 'container' && (
              <>
                <span className="statusbar-sep" />
                <span className="statusbar-meta" style={{ color: 'var(--ui-accent)', opacity: 1 }}>
                  CONTAINER
                </span>
              </>
            )}
            {sessionInfo?.kind === 'serial' && (
              <>
                <span className="statusbar-sep" />
                <span className="statusbar-meta" style={{ color: 'var(--ui-warn)', opacity: 1 }}>
                  SERIAL
                </span>
              </>
            )}
            {isSsh && sessionInfo?.negotiatedKex && (
              <>
                <span className="statusbar-sep" />
                <span className="statusbar-meta" title={`KEX: ${sessionInfo.negotiatedKex}`}>
                  {sessionInfo.negotiatedKex.includes('mlkem') ? 'PQC' : 'SSH'}
                </span>
              </>
            )}
            {isSsh && sessionState === 'running' && (
              <button
                type="button"
                className={`statusbar-btn ${statsEnabled ? 'is-active' : ''}`}
                title={t('stats.toggle')}
                onClick={() => setStatsEnabled((v) => !v)}
              >
                <Activity size={11} />
                {statsEnabled && hostStats ? (
                  <span className="stats-inline-meters">
                    <span className="stat-meter">
                      <span>CPU</span>
                      <span className="stat-bar">
                        <span
                          className={`stat-fill tone-${statBarTone(hostStats.cpuUsagePct)}`}
                          style={{ width: `${Math.min(100, Math.max(4, hostStats.cpuUsagePct ?? 0))}%` }}
                        />
                      </span>
                      <span>{hostStats.cpuUsagePct !== null ? `${Math.round(hostStats.cpuUsagePct)}%` : '—'}</span>
                    </span>
                    {hostStats.memUsedMib !== null && hostStats.memTotalMib !== null && hostStats.memTotalMib > 0 && (() => {
                      const memPct = Math.round((hostStats.memUsedMib / hostStats.memTotalMib) * 100);
                      return (
                        <span className="stat-meter">
                          <span>MEM</span>
                          <span className="stat-bar">
                            <span
                              className={`stat-fill tone-${statBarTone(memPct)}`}
                              style={{ width: `${Math.min(100, Math.max(4, memPct))}%` }}
                            />
                          </span>
                          <span>{(hostStats.memUsedMib / 1024).toFixed(1)}/{(hostStats.memTotalMib / 1024).toFixed(0)}G</span>
                        </span>
                      );
                    })()}
                    {hostStats.diskRootPct !== null && (
                      <span className="stat-meter">
                        <span>/</span>
                        <span className="stat-bar">
                          <span
                            className={`stat-fill tone-${statBarTone(hostStats.diskRootPct)}`}
                            style={{ width: `${Math.min(100, Math.max(4, hostStats.diskRootPct))}%` }}
                          />
                        </span>
                        <span>{hostStats.diskRootPct}%</span>
                      </span>
                    )}
                  </span>
                ) : (
                  <span className="statusbar-caption">{t('pane.statsLabel')}</span>
                )}
              </button>
            )}
            {isSsh && (
              <button
                type="button"
                className={`statusbar-btn ${logsOpen ? 'is-active' : ''}`}
                title={t('pane.logs')}
                onClick={() => setLogsOpen((v) => !v)}
              >
                <ScrollText size={11} />
                <span className="statusbar-caption">{t('pane.logs')}</span>
              </button>
            )}
            {isSsh && ephemeralForwards.length > 0 && (
              <div
                className="ephemeral-pf-anchor"
                onMouseDown={(e) => e.stopPropagation()}
              >
                <button
                  type="button"
                  className={`statusbar-btn ephemeral-pf-capsule ${ephemeralPfOpen ? 'is-active' : ''}`}
                  title={t('pf.ephemeralTitle')}
                  onClick={() => setEphemeralPfOpen((v) => !v)}
                >
                  <ArrowRightLeft size={11} />
                  <span>
                    {ephemeralForwards.length === 1
                      ? `:${ephemeralForwards[0].localPort}→:${ephemeralForwards[0].remotePort}`
                      : `${ephemeralForwards.length} ${t('pf.ephemeralMultiSuffix')}`}
                  </span>
                </button>
                {ephemeralPfPresence.mounted && (
                  <Drawer
                    open={ephemeralPfOpen}
                    externalPhase={ephemeralPfPresence.phase}
                    onClose={() => setEphemeralPfOpen(false)}
                    modal={false}
                    closeOnClickOutside
                    autoFocus={false}
                    ariaLabel={t('pf.ephemeralTitle')}
                    className="ephemeral-pf-popover anim-popover is-above"
                  >
                    <div className="ephemeral-pf-popover-hdr">
                      <strong>{t('pf.ephemeralTitle')}</strong>
                      <button
                        type="button"
                        className="icon-btn btn-compact"
                        onClick={() => setEphemeralPfOpen(false)}
                      >
                        <X size={12} />
                      </button>
                    </div>
                    <div className="ephemeral-pf-list">
                      {ephemeralForwards.map((fw) => {
                        const savedOrig = ephemeralOriginalUrlRef.current.get(fw.ruleId);
                        const localUrl = savedOrig
                          ? rewriteUrlForLocalForward(savedOrig, fw.localPort)
                          : `http://127.0.0.1:${fw.localPort}`;
                        return (
                          <div key={fw.ruleId} className="ephemeral-pf-row">
                            <div className="ephemeral-pf-info">
                              <code className="mono-xs">
                                127.0.0.1:{fw.localPort} → {fw.remoteHost}:{fw.remotePort}
                              </code>
                            </div>
                            <div className="ephemeral-pf-actions">
                              <button
                                type="button"
                                className="btn-ghost btn-xs"
                                title={t('pf.ephemeralOpen')}
                                onClick={() => void openExternalUrl(localUrl)}
                              >
                                <ExternalLink size={11} />
                              </button>
                              <button
                                type="button"
                                className="btn-ghost btn-xs"
                                title={t('pf.ephemeralCopy')}
                                onClick={() => {
                                  void clipboardWriteText(localUrl);
                                  onNotifyRef.current?.(t('link.copied'), 'ok');
                                }}
                              >
                                <Copy size={11} />
                              </button>
                              <button
                                type="button"
                                className="btn-ghost btn-xs text-danger"
                                title={t('pf.ephemeralStop')}
                                onClick={() => {
                                  void stopEphemeralLocalForward(fw.ruleId)
                                    .then(() => {
                                      ephemeralOriginalUrlRef.current.delete(fw.ruleId);
                                      refreshEphemeralForwards();
                                      onNotifyRef.current?.(t('pf.ephemeralStopped'), 'info');
                                    })
                                    .catch((err) => {
                                      onNotifyRef.current?.(
                                        (err as FlipErrorPayload)?.detail || String(err),
                                        'danger',
                                      );
                                    });
                                }}
                              >
                                <X size={11} />
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </Drawer>
                )}
              </div>
            )}
          </div>

          <div className="statusbar-group right">
            {mcpClientName && (
              <span className="statusbar-meta" style={{ color: 'var(--ui-mcp)', opacity: 1 }} title={`MCP: ${mcpClientName}`}>
                <Cpu size={11} style={{ verticalAlign: -2, marginRight: 3 }} />
                MCP
              </span>
            )}
            {sessionInfo?.programStatus && sessionInfo.programStatus !== 'idle' && (
              <span
                className="statusbar-meta"
                style={{ display: 'inline-flex', alignItems: 'center', gap: 4, opacity: 1 }}
                title={
                  sessionInfo.privateMode
                    ? sessionInfo.programStatus
                    : sessionInfo.programStatusMessage || sessionInfo.programStatus
                }
              >
                <span className={`program-status-dot is-ps-${sessionInfo.programStatus}`} />
                <span>
                  {sessionInfo.programStatus === 'waiting'
                    ? t('park.bucketNeedsYou')
                    : sessionInfo.programStatus === 'failed'
                      ? t('park.bucketFailed')
                      : sessionInfo.programStatus === 'done'
                        ? t('park.bucketDone')
                        : t('park.bucketWorking')}
                </span>
              </span>
            )}
            <button
              type="button"
              className={`statusbar-btn ${timelineOpen ? 'is-active' : ''}`}
              title={`${t('pane.timeline')} · ${siStatus === 'active'
                ? t('pane.siActive')
                : siStatus === 'injecting'
                  ? t('pane.siInjecting')
                  : siStatus === 'disabled'
                    ? t('pane.siDisabled')
                    : t('pane.siUnsupported')}`}
              onClick={() => setTimelineOpen((v) => !v)}
            >
              <span className="env-dot" style={{ background: siDotColor }} />
              <History size={12} />
              <span className="statusbar-caption">
                {t('pane.timeline')} ({effectiveBlocks.length})
              </span>
            </button>
            {isSsh && sessionInfo?.hostId && onOpenSftp && (
              <button
                type="button"
                className={`statusbar-btn ${inlineSftpOpen ? 'is-active' : ''}`}
                title={t('sftp.inlineTitle')}
                onClick={() => {
                  setTimelineOpen(false);
                  setLogsOpen(false);
                  setTmuxDrawerOpen(false);
                  setInlineSftpOpen((v) => !v);
                }}
              >
                <FolderOpen size={11} />
                <span className="statusbar-caption">SFTP</span>
              </button>
            )}
            {isSsh && sessionInfo?.hostId && (
              <button
                type="button"
                className={`statusbar-btn ${tmuxDrawerOpen || sessionInfo.tmuxBinding ? 'is-active' : ''}`}
                title={t('tmux.drawerTooltip')}
                onClick={() => {
                  setTimelineOpen(false);
                  setLogsOpen(false);
                  setInlineSftpOpen(false);
                  setTmuxDrawerOpen((v) => !v);
                }}
              >
                <Layers size={12} />
                <span className={sessionInfo.tmuxBinding ? undefined : 'statusbar-caption'}>
                  {sessionInfo.tmuxBinding
                    ? `${sessionInfo.tmuxBinding.controlMode ? 'tmux -CC' : 'tmux'}: ${sessionInfo.tmuxBinding.sessionName}${sessionInfo.tmuxBinding.readOnly ? ' (RO)' : ''}`
                    : 'tmux'}
                </span>
              </button>
            )}
            {sessionInfo?.tmuxBinding?.controlMode &&
              sessionInfo.tmuxBinding.controlClientId &&
              !sessionInfo.tmuxBinding.readOnly &&
              !isEnded && (
                <button
                  type="button"
                  className="statusbar-btn"
                  title={t('tmux.ccNewWindow')}
                  onClick={() => {
                    const ccId = sessionInfo.tmuxBinding?.controlClientId;
                    if (!ccId) return;
                    void tmuxCcNewWindow(ccId).catch((err) => {
                      onNotify?.(String((err as { detail?: string })?.detail || err), 'danger');
                    });
                  }}
                >
                  <span>+ {t('tmux.ccNewWindow')}</span>
                </button>
              )}
            {sessionInfo?.tmuxBinding && !isEnded && (
              <button
                type="button"
                className="statusbar-btn"
                title={
                  sessionInfo.tmuxBinding.controlMode
                    ? t('tmux.ccDetach')
                    : t('tmux.detachTooltip')
                }
                onClick={() => {
                  const ccId = sessionInfo.tmuxBinding?.controlMode
                    ? sessionInfo.tmuxBinding.controlClientId
                    : null;
                  const req = ccId ? tmuxCcDetach(ccId) : tmuxDetachSession(sessionId);
                  void req.catch((err) => {
                    onNotify?.(String((err as { detail?: string })?.detail || err), 'danger');
                  });
                }}
              >
                <Unlink size={11} />
                <span>
                  {sessionInfo.tmuxBinding.controlMode ? t('tmux.ccDetach') : t('tmux.detach')}
                </span>
              </button>
            )}
            {isProtectedHost && !isEnded && (
              <button
                type="button"
                className={`statusbar-btn ${tempUnlock ? 'is-active' : ''}`}
                title={
                  tempUnlock
                    ? `${t('protect.unlockedHint')} — ${t('protect.relock')}`
                    : `${protectionMode === 'strict_readonly' ? t('protect.strictReadonly') : t('protect.guarded')} — ${t('protect.tempUnlock')}`
                }
                onClick={() => void handleToggleTempUnlock()}
              >
                {tempUnlock ? (
                  <>
                    <Unlock size={11} style={{ color: 'var(--ui-warn)' }} />
                    <span className="tabular-nums">
                      {formatUnlockCountdown(unlockRemainingSecs)} · {t('protect.relock')}
                    </span>
                  </>
                ) : (
                  <>
                    {protectionMode === 'strict_readonly' ? (
                      <Lock size={11} style={{ color: 'var(--ui-danger)' }} />
                    ) : (
                      <Shield size={11} style={{ color: 'var(--ui-warn)' }} />
                    )}
                    <span>
                      {protectionMode === 'strict_readonly'
                        ? t('protect.badgeStrict')
                        : t('protect.badgeGuarded')}
                    </span>
                  </>
                )}
              </button>
            )}
            {onTogglePrivateMode && !isEnded && (
              <button
                type="button"
                className={`statusbar-btn ${sessionInfo?.privateMode ? 'is-active' : ''}`}
                title={t('pane.privateModeHint')}
                onClick={() => onTogglePrivateMode(sessionId)}
              >
                <EyeOff size={11} />
                <span className="statusbar-caption">{t('pane.privateMode')}</span>
              </button>
            )}
            {onToggleRecording && !isEnded && !sessionInfo?.privateMode && (
              <button
                type="button"
                className={`statusbar-btn ${sessionInfo?.recordingLogId ? 'is-rec' : ''}`}
                title={sessionInfo?.recordingLogId ? t('pane.recordStop') : t('pane.recordStart')}
                onClick={() => onToggleRecording(sessionId)}
              >
                {sessionInfo?.recordingLogId ? (
                  <>
                    <span className="rec-pulse-dot" />
                    <span>{t('pane.recordStop')}</span>
                  </>
                ) : (
                  <>
                    <Circle size={10} />
                    <span className="statusbar-caption">{t('pane.recordStart')}</span>
                  </>
                )}
              </button>
            )}
            <span className="statusbar-sep" />
            <span className="statusbar-meta">
              {cols > 0 && rows > 0 ? `${cols}×${rows} · ` : ''}
              {activeRenderer === 'webgl' ? t('pane.rendererWebgl') : t('pane.rendererDom')}
            </span>
          </div>
        </footer>
      )}
    </div>
  );
};

export const TerminalPane = React.memo(TerminalPaneInner);
TerminalPane.displayName = 'TerminalPane';
