import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  ArrowDown,
  Check,
  Columns2,
  Copy,
  Cpu,
  Download,
  Eraser,
  EyeOff,
  FolderOpen,
  Layers,
  Lock,
  Maximize2,
  Minimize2,
  Radio,
  Rows2,
  ScrollText,
  Search,
  Shield,
  Unlock,
  Upload,
  X,
} from 'lucide-react';
import { Terminal, type ILink } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { SearchAddon } from '@xterm/addon-search';
import { WebglAddon } from '@xterm/addon-webgl';
import '@xterm/xterm/css/xterm.css';

import type {
  AppSettings,
  CommandBlock,
  CommandHistoryRecord,
  ConnectionLogEntry,
  EnvTag,
  HostProtectionMode,
  PasteConfirmation,
  RemoteHostStats,
  SessionInfo,
  SplitDropPlacement,
  TempProtectionUnlockStatus,
  ThemeDefinition,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  ackTerminalOutput,
  clipboardReadText,
  clipboardWriteText,
  dispatchAutomatedInput,
  exportTextFile,
  getCommandBlocks,
  getSessionHostStats,
  getSessionTempUnlock,
  grantSessionTempUnlock,
  openExternalUrl,
  resizeSession,
  revokeSessionTempUnlock,
  searchCommandHistory,
  sendTerminalInput,
  sessionAttach,
  sessionDetach,
} from '../lib/ipc';
import {
  computeAutocompleteItems,
  extractTypedCommandFromLine,
  type AutocompleteItem,
} from '../lib/autocomplete';
import {
  applyAnsiHighlight,
  compileHighlightRules,
  normalizeStaleZshPromptSp,
} from '../lib/highlighter';
import { buildXtermTheme } from '../lib/theme';
import { AutocompletePopup } from './AutocompletePopup';
import { InlineSftpDrawer } from './InlineSftpDrawer';

export interface TerminalPaneHandle {
  focus: () => void;
  pasteText: (text: string) => void;
  clearBuffer: () => void;
  getDimensions: () => { cols: number; rows: number };
  getRendererMode: () => 'webgl' | 'dom';
  getLineText: (lineIndex: number) => string;
  getLastBlockOutput: () => string;
  getTotalReceivedBytes: () => number;
  getRecentText: () => string;
  getSelectedText: () => string;
  subscribeRawChunk: (cb: (text: string) => void) => () => void;
}

interface TerminalPaneProps {
  paneId: string;
  sessionId: string;
  sessionInfo?: SessionInfo;
  connectionLogs?: ConnectionLogEntry[];
  commandBlocks?: CommandBlock[];
  isTabActive: boolean;
  isPaneFocused: boolean;
  isSplitPane?: boolean;
  isZoomed?: boolean;
  broadcastMode?: 'off' | 'all' | 'selected';
  isBroadcastTarget?: boolean;
  isDragOver?: boolean;
  draggingTabId?: string | null;
  onDropTabToSplit?: (sourceTabId: string, targetPaneId: string, placement: SplitDropPlacement) => void;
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
  onToggleRecording?: (sessionId: string) => void;
  onTogglePrivateMode?: (sessionId: string) => void;
  onSplitRight?: () => void;
  onSplitDown?: () => void;
  onOpenSearch?: () => void;
  onBell?: (sessionId: string) => void;
  onBackgroundOutput?: (sessionId: string) => void;
  onNotify?: (text: string, tone?: 'ok' | 'info' | 'warn' | 'danger') => void;
  onRegisterHandle?: (sessionId: string, handle: TerminalPaneHandle | null) => void;
  onFirstOutput?: (sessionId: string) => void;
}

const ACK_BATCH_BYTES = 64 * 1024;
const URL_REGEX = /https?:\/\/[^\s<>"'`)\]]+/g;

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

export const TerminalPane: React.FC<TerminalPaneProps> = ({
  paneId,
  sessionId,
  sessionInfo,
  connectionLogs = [],
  commandBlocks = [],
  isTabActive,
  isPaneFocused,
  isSplitPane = false,
  isZoomed = false,
  broadcastMode = 'off',
  isBroadcastTarget = false,
  isDragOver = false,
  draggingTabId = null,
  onDropTabToSplit,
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
  onToggleRecording,
  onTogglePrivateMode,
  onSplitRight,
  onSplitDown,
  onOpenSearch,
  onBell,
  onBackgroundOutput,
  onNotify,
  onRegisterHandle,
  onFirstOutput,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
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
  const [statsEnabled, setStatsEnabled] = useState(false);
  const [hostStats, setHostStats] = useState<RemoteHostStats | null>(null);
  const [hydratedBlocks, setHydratedBlocks] = useState<CommandBlock[] | null>(null);
  const [termDims, setTermDims] = useState<{ cols: number; rows: number }>(() => ({
    cols: sessionInfo?.cols ?? 0,
    rows: sessionInfo?.rows ?? 0,
  }));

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
  const lastProtectionToastAtRef = useRef<number>(0);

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

  // Command Autocomplete popup state (V1: built-in CLI specs + FTS5 history)
  const [acState, setAcState] = useState<{
    items: AutocompleteItem[];
    selectedIndex: number;
    left: number;
    top: number;
    placeAbove: boolean;
  } | null>(null);
  const acStateRef = useRef(acState);
  acStateRef.current = acState;
  const historyCacheRef = useRef<CommandHistoryRecord[]>([]);
  const oscPromptAnchorRef = useRef<{ absLine: number; col: number } | null>(null);
  const isCommandExecutingRef = useRef(false);
  const acSuppressedRef = useRef(false);
  const lastUserInputAtRef = useRef(0);
  const acTimerRef = useRef<number | null>(null);

  const dismissAutocomplete = useCallback(() => {
    if (acTimerRef.current !== null) {
      window.clearTimeout(acTimerRef.current);
      acTimerRef.current = null;
    }
    if (acStateRef.current !== null) {
      acStateRef.current = null;
      setAcState(null);
    }
  }, []);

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
      if (isBroadcastTargetRef.current && onBroadcastInputRef.current) {
        onBroadcastInputRef.current(item.insertText);
      } else {
        void sendTerminalInput(sessionId, item.insertText).catch((err) => {
          const code = (err as { code?: string })?.code;
          if (code === 'HOST_STRICT_READONLY_DENIED' || code === 'HOST_PROTECTED_DENIED') {
            onNotifyRef.current?.(
              code === 'HOST_STRICT_READONLY_DENIED'
                ? t('protect.blockedStrict')
                : t('protect.blockedGuarded'),
              'warn',
            );
          }
        });
      }
      termRef.current?.focus();
    },
    [dismissAutocomplete, sessionId, t],
  );

  const evaluateAutocompleteNow = useCallback(
    (manual = false) => {
      const term = termRef.current;
      const hostEl = containerRef.current;
      if (!term || !hostEl) return;
      if (settingsRef.current.terminal.autocompleteEnabled === false && !manual) {
        dismissAutocomplete();
        return;
      }
      if (!isPaneFocusedRef.current || !isTabActiveRef.current) {
        dismissAutocomplete();
        return;
      }
      if (term.buffer.active.type !== 'normal' || isCommandExecutingRef.current) {
        dismissAutocomplete();
        return;
      }
      if (acSuppressedRef.current && !manual) {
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
      const anchor =
        oscPromptAnchorRef.current && oscPromptAnchorRef.current.absLine === absLine
          ? oscPromptAnchorRef.current.col
          : null;
      const typed = extractTypedCommandFromLine(beforeCursor, anchor);
      if (typed === null) {
        dismissAutocomplete();
        return;
      }
      const items = computeAutocompleteItems(typed, historyCacheRef.current, manual, 8);
      if (items.length === 0) {
        dismissAutocomplete();
        return;
      }

      const hostRect = hostEl.getBoundingClientRect();
      const offsetLeft = hostEl.offsetLeft;
      const offsetTop = hostEl.offsetTop;
      const pad = settingsRef.current.terminal.paddingPx ?? 12;
      const innerW = Math.max(1, hostRect.width - pad * 2);
      const innerH = Math.max(1, hostRect.height - pad * 2);
      const cellW = innerW / Math.max(1, term.cols);
      const cellH = innerH / Math.max(1, term.rows);
      const popupW = Math.min(440, Math.max(240, hostRect.width - 24));
      const rawLeft = offsetLeft + pad + buf.cursorX * cellW;
      const left = Math.max(offsetLeft + 8, Math.min(rawLeft, offsetLeft + hostRect.width - popupW - 8));
      const cursorBottomY = pad + (buf.cursorY + 1) * cellH + 4;
      const placeAbove = cursorBottomY + 230 > hostRect.height && buf.cursorY > 5;
      const top = offsetTop + (placeAbove ? Math.max(8, pad + buf.cursorY * cellH - 6) : cursorBottomY);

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
    },
    [dismissAutocomplete],
  );

  const scheduleAutocompleteRefresh = useCallback(
    (manual = false, delayMs = 45) => {
      if (acTimerRef.current !== null) {
        window.clearTimeout(acTimerRef.current);
      }
      acTimerRef.current = window.setTimeout(() => {
        acTimerRef.current = null;
        evaluateAutocompleteNow(manual);
      }, delayMs);
    },
    [evaluateAutocompleteNow],
  );

  // Keep a lightweight per-pane history cache fresh for zero-latency autocomplete ranking
  useEffect(() => {
    if (settings.terminal.autocompleteEnabled === false) return;
    let cancelled = false;
    void searchCommandHistory('', sessionInfo?.hostId ?? null, 160)
      .then((hostHist) => {
        if (cancelled) return;
        if (hostHist.length >= 40 || !sessionInfo?.hostId) {
          historyCacheRef.current = hostHist;
          return;
        }
        return searchCommandHistory('', null, 160).then((allHist) => {
          if (cancelled) return;
          const merged = [...hostHist];
          const seen = new Set(hostHist.map((x) => x.command));
          for (const rec of allHist) {
            if (!seen.has(rec.command)) {
              seen.add(rec.command);
              merged.push(rec);
            }
          }
          historyCacheRef.current = merged;
        });
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [sessionInfo?.hostId, commandBlocks.length, settings.terminal.autocompleteEnabled]);

  useEffect(() => {
    if (!isPaneFocused || !isTabActive) {
      dismissAutocomplete();
    }
  }, [isPaneFocused, isTabActive, dismissAutocomplete]);

  const highlightRulesRef = useRef(
    compileHighlightRules(settings.highlight, sessionInfo?.hostId),
  );
  highlightRulesRef.current = compileHighlightRules(settings.highlight, sessionInfo?.hostId);

  const blockLinesRef = useRef<Map<string, { start: number; end?: number }>>(new Map());

  useEffect(() => {
    if (!timelineOpen) return;
    let cancelled = false;
    void getCommandBlocks(sessionId)
      .then((list) => {
        if (!cancelled) setHydratedBlocks(list);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [timelineOpen, sessionId, commandBlocks.length]);

  const effectiveBlocks =
    commandBlocks.length >= (hydratedBlocks?.length ?? 0)
      ? commandBlocks
      : (hydratedBlocks ?? commandBlocks);

  const [searchQuery, setSearchQuery] = useState('');
  const [searchRegex, setSearchRegex] = useState(false);
  const [searchCase, setSearchCase] = useState(false);
  const [searchWholeWord, setSearchWholeWord] = useState(false);
  const [searchResults, setSearchResults] = useState<{ index: number; count: number } | null>(null);
  const [scrolledUp, setScrolledUp] = useState(false);
  const [hasNewOutput, setHasNewOutput] = useState(false);
  const [bellFlash, setBellFlash] = useState(false);
  const [termCtxMenu, setTermCtxMenu] = useState<{
    x: number;
    y: number;
    hasSelection: boolean;
  } | null>(null);
  const [connectElapsedSec, setConnectElapsedSec] = useState(0);
  const [tabDropPlacement, setTabDropPlacement] = useState<SplitDropPlacement | null>(null);

  useEffect(() => {
    if (!draggingTabId) {
      setTabDropPlacement(null);
    }
  }, [draggingTabId]);

  const scrolledUpRef = useRef(false);
  const lastSentDimsRef = useRef<{ cols: number; rows: number }>({ cols: 0, rows: 0 });
  const receivedBytesRef = useRef(0);
  const recentTextRef = useRef('');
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

  const applyRenderer = useCallback((term: Terminal, desired: 'webgl' | 'dom') => {
    if (webglRef.current) {
      try {
        webglRef.current.dispose();
      } catch {
        // ignore dispose errors
      }
      webglRef.current = null;
    }

    if (desired === 'webgl') {
      try {
        const addon = new WebglAddon();
        addon.onContextLoss(() => {
          try {
            addon.dispose();
          } catch {
            // ignore
          }
          webglRef.current = null;
          rendererModeRef.current = 'dom';
          setActiveRenderer('dom');
        });
        term.loadAddon(addon);
        webglRef.current = addon;
        rendererModeRef.current = 'webgl';
        setActiveRenderer('webgl');
        return;
      } catch {
        // Fall through cleanly to DOM renderer
      }
    }
    rendererModeRef.current = 'dom';
    setActiveRenderer('dom');
  }, []);

  useEffect(() => {
    const host = containerRef.current;
    if (!host) return;

    let disposed = false;
    let unackedBytes = 0;
    let resizeRaf = 0;
    let resizeSendTimer: number | null = null;
    lastSentDimsRef.current = { cols: 0, rows: 0 };
    const decoder = new TextDecoder('utf-8', { fatal: false });
    receivedBytesRef.current = 0;
    recentTextRef.current = '';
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
      theme: buildXtermTheme(theme),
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

    const updateScrollState = () => {
      if (disposed) return;
      const buf = term.buffer.active;
      const isUp = buf.type === 'normal' && buf.baseY - buf.viewportY >= 2;
      if (scrolledUpRef.current !== isUp) {
        scrolledUpRef.current = isUp;
        setScrolledUp(isUp);
        if (!isUp) setHasNewOutput(false);
      }
    };
    const scrollDisposable = term.onScroll(updateScrollState);

    termRef.current = term;
    fitRef.current = fitAddon;
    searchRef.current = searchAddon;

    applyRenderer(term, curSettings.terminal.renderer);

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

    const osc133Disposable = term.parser.registerOscHandler(133, (data: string) => {
      const code = data.trim().charAt(0);
      if (code === 'B') {
        const buf = term.buffer.active;
        oscPromptAnchorRef.current = { absLine: buf.baseY + buf.cursorY, col: buf.cursorX };
        isCommandExecutingRef.current = false;
      } else if (code === 'C') {
        isCommandExecutingRef.current = true;
        dismissAutocomplete();
      } else if (code === 'A' || code === 'D') {
        isCommandExecutingRef.current = false;
        oscPromptAnchorRef.current = null;
        dismissAutocomplete();
      }
      return false;
    });

    const linkDisposable = term.registerLinkProvider({
      provideLinks(bufferLineNumber, callback) {
        const line = term.buffer.active.getLine(bufferLineNumber - 1);
        if (!line) {
          callback(undefined);
          return;
        }
        const text = line.translateToString(true);
        const links: ILink[] = [];
        URL_REGEX.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = URL_REGEX.exec(text)) !== null) {
          const url = match[0];
          const startX = match.index + 1;
          const endX = match.index + url.length;
          links.push({
            range: {
              start: { x: startX, y: bufferLineNumber },
              end: { x: endX, y: bufferLineNumber },
            },
            text: url,
            activate(ev, linkText) {
              if (ev.metaKey || ev.ctrlKey) {
                void openExternalUrl(linkText);
              }
            },
          });
        }
        callback(links.length > 0 ? links : undefined);
      },
    });

    term.attachCustomKeyEventHandler((ev: KeyboardEvent) => {
      // Manual Ctrl+Space trigger for Command Autocomplete
      if (ev.type === 'keydown' && ev.ctrlKey && !ev.metaKey && !ev.altKey && ev.code === 'Space') {
        ev.preventDefault();
        acSuppressedRef.current = false;
        scheduleAutocompleteRefresh(true, 0);
        return false;
      }

      // Keyboard navigation when Command Autocomplete popup is open (Enter always executes normally!)
      const activeAc = acStateRef.current;
      if (ev.type === 'keydown' && activeAc && activeAc.items.length > 0) {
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
        if (ev.key === 'Tab' && !ev.shiftKey && !ev.metaKey && !ev.ctrlKey && !ev.altKey) {
          ev.preventDefault();
          const picked = activeAc.items[activeAc.selectedIndex] ?? activeAc.items[0];
          if (picked) acceptAutocomplete(picked);
          return false;
        }
        if (ev.key === 'Escape') {
          ev.preventDefault();
          acSuppressedRef.current = true;
          dismissAutocomplete();
          return false;
        }
        if (ev.key === 'Enter') {
          dismissAutocomplete();
          return true;
        }
      }

      const isMod = ev.metaKey;
      if (isMod && ev.type === 'keydown') {
        const lower = ev.key.toLowerCase();
        if (
          lower === 't' ||
          lower === 'w' ||
          lower === 'd' ||
          lower === 'f' ||
          lower === 'k' ||
          lower === 'b' ||
          lower === 'r' ||
          lower === ',' ||
          ev.key === '[' ||
          ev.key === ']' ||
          ev.key === '=' ||
          ev.key === '+' ||
          ev.key === '-' ||
          ev.key === '_' ||
          ev.key === '0' ||
          (ev.altKey && ev.key.startsWith('Arrow')) ||
          (ev.shiftKey && ev.key === 'Enter') ||
          (ev.key >= '1' && ev.key <= '9')
        ) {
          return false;
        }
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
                  ? t('protect.blockedStrict')
                  : t('protect.blockedGuarded'),
                'warn',
              );
            }
          }
        });
      }

      if (
        data.includes('\r') ||
        data.includes('\n') ||
        data.includes('\x03') ||
        data.includes('\x04') ||
        data.includes('\x15') ||
        data.includes('\x1b')
      ) {
        acSuppressedRef.current = false;
        lastUserInputAtRef.current = 0;
        dismissAutocomplete();
      } else if (settingsRef.current.terminal.autocompleteEnabled !== false) {
        acSuppressedRef.current = false;
        lastUserInputAtRef.current = Date.now();
        scheduleAutocompleteRefresh(false, 45);
      }
    });

    const binaryDisposable = term.onBinary((data) => {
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
                  ? t('protect.blockedStrict')
                  : t('protect.blockedGuarded'),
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
          setTermDims({ cols, rows });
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
      resizeRaf = requestAnimationFrame(() => syncFit(false));
    });
    resizeObserver.observe(host);

    // Fit synchronously BEFORE attaching the session stream so xterm never renders
    // initial shell/PROMPT_SP bytes at its default 80x24 size before the first layout pass.
    syncFit(true);
    requestAnimationFrame(() => syncFit(true));

    let attachToken: number | null = null;
    void sessionAttach(sessionId, (chunk: Uint8Array) => {
      if (disposed || chunk.byteLength === 0) return;
      const len = chunk.byteLength;
      receivedBytesRef.current += len;

      const decoded = decoder.decode(chunk, { stream: true });
      if (decoded) {
        const next = recentTextRef.current + decoded;
        recentTextRef.current = next.length > 16384 ? next.slice(next.length - 16384) : next;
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

      let writePayload: Uint8Array | string;
      if (activeRules.length > 0 && decoded && len <= 65536) {
        writePayload = applyAnsiHighlight(normalizedText ?? decoded, activeRules);
      } else if (normalizedText !== null) {
        writePayload = normalizedText;
      } else {
        writePayload = chunk;
      }

      term.write(writePayload, () => {
        if (disposed) return;
        if (scrolledUpRef.current) {
          setHasNewOutput(true);
        }
        unackedBytes += len;
        if (unackedBytes >= ACK_BATCH_BYTES) {
          const toAck = unackedBytes;
          unackedBytes = 0;
          void ackTerminalOutput(sessionId, toAck);
        }
        // Re-evaluate autocomplete right after local/remote echo finishes rendering into xterm buffer
        if (
          lastUserInputAtRef.current > 0 &&
          Date.now() - lastUserInputAtRef.current < 550 &&
          settingsRef.current.terminal.autocompleteEnabled !== false
        ) {
          scheduleAutocompleteRefresh(false, 20);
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

    const ackFlushTimer = window.setInterval(() => {
      if (!disposed && unackedBytes > 0) {
        const toAck = unackedBytes;
        unackedBytes = 0;
        void ackTerminalOutput(sessionId, toAck);
      }
    }, 120);

    onRegisterHandle?.(sessionId, {
      focus: () => term.focus(),
      pasteText: (text: string) => term.paste(text),
      clearBuffer: () => {
        term.clear();
        term.scrollToBottom();
        scrolledUpRef.current = false;
        setScrolledUp(false);
        setHasNewOutput(false);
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
      getRecentText: () => recentTextRef.current,
      getSelectedText: () => term.getSelection(),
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
      window.clearInterval(ackFlushTimer);
      if (resizeSendTimer !== null) window.clearTimeout(resizeSendTimer);
      if (bellTimer !== null) window.clearTimeout(bellTimer);
      if (resizeRaf) cancelAnimationFrame(resizeRaf);
      resizeObserver.disconnect();
      dismissAutocomplete();
      searchResDisposable.dispose();
      bellDisposable.dispose();
      scrollDisposable.dispose();
      osc52Disposable.dispose();
      osc133Disposable.dispose();
      linkDisposable.dispose();
      dataDisposable.dispose();
      binaryDisposable.dispose();
      if (webglRef.current) {
        try {
          webglRef.current.dispose();
        } catch {
          // ignore
        }
        webglRef.current = null;
      }
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
      searchRef.current = null;
      if (attachToken !== null) {
        void sessionDetach(sessionId, attachToken);
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionId]);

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
            setTermDims({ cols: termRef.current.cols, rows: termRef.current.rows });
            void resizeSession(sessionId, termRef.current.cols, termRef.current.rows);
          }
        } catch {
          // ignore
        }
      });
      return () => cancelAnimationFrame(raf);
    }
  }, [settings, theme, sessionId]);

  useEffect(() => {
    const term = termRef.current;
    if (!term) return;
    if (rendererModeRef.current !== settings.terminal.renderer) {
      applyRenderer(term, settings.terminal.renderer);
    }
  }, [settings.terminal.renderer, applyRenderer]);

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
            setTermDims({ cols: term.cols, rows: term.rows });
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
  }, [isTabActive, isPaneFocused, isZoomed, searchOpen, sessionId]);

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
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') close();
    };
    window.addEventListener('click', close);
    window.addEventListener('blur', close);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('click', close);
      window.removeEventListener('blur', close);
      window.removeEventListener('keydown', onKey);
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

  const handleHostMouseUp = () => {
    if (!settingsRef.current.terminal.copyOnSelect) return;
    const term = termRef.current;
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

  // Track xterm buffer line bounds for each Command Block so user can copy/export exact block output
  useEffect(() => {
    const term = termRef.current;
    if (!term || commandBlocks.length === 0) return;
    const curAbsLine = term.buffer.active.baseY + term.buffer.active.cursorY;
    for (const blk of commandBlocks) {
      const existing = blockLinesRef.current.get(blk.id);
      if (!existing) {
        blockLinesRef.current.set(blk.id, { start: Math.max(0, curAbsLine - 1) });
      } else if (blk.exitCode !== null && existing.end === undefined) {
        existing.end = curAbsLine;
      }
    }
  }, [commandBlocks]);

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

  const extractBlockOutput = (blockId: string): string => {
    const term = termRef.current;
    if (!term) return '';
    const buf = term.buffer.active;
    const range = blockLinesRef.current.get(blockId);
    const total = buf.baseY + buf.cursorY;
    const start = range ? Math.max(0, range.start) : Math.max(0, total - 40);
    const end = range?.end !== undefined ? Math.min(buf.length - 1, range.end) : Math.min(buf.length - 1, total);
    const lines: string[] = [];
    for (let i = start; i <= end; i += 1) {
      const ln = buf.getLine(i)?.translateToString(true);
      if (ln !== undefined) lines.push(ln);
    }
    return lines.join('\n').trim();
  };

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
      onMouseDown={() => onFocusPane(paneId)}
      onContextMenu={handleContextMenu}
    >
      {(isSplitPane || isZoomed || broadcastMode !== 'off') && (
        <div className={`pane-micro-hdr ${isPaneFocused ? 'is-focused' : ''} ${isBroadcastTarget ? 'is-broadcast' : ''}`}>
          <div className="pane-micro-left">
            <span className={envTag ? `env-dot env-dot-${envTag}` : `status-dot status-${sessionState}`} />
            {envTag === 'prod' && <span className="tab-prod-badge">PROD</span>}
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
            {onToggleZoom && (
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
            title={t('pane.searchPrev')}
            onClick={() => runSearch('prev')}
          >
            ↑
          </button>
          <button
            type="button"
            className="search-nav-btn"
            title={t('pane.searchNext')}
            onClick={() => runSearch('next')}
          >
            ↓
          </button>
          <button
            type="button"
            className="search-nav-btn"
            title={t('pane.close')}
            onClick={handleCloseSearch}
          >
            <X size={12} />
          </button>
        </div>
      )}

      <div
        className="terminal-host"
        ref={containerRef}
        onMouseUp={handleHostMouseUp}
        onPaste={(e) => {
          e.preventDefault();
        }}
      />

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

      {termCtxMenu && (
        <div
          className="ui-ctx-menu"
          style={{ left: termCtxMenu.x, top: termCtxMenu.y, minWidth: 204 }}
          onMouseDown={(e) => e.stopPropagation()}
          onClick={(e) => e.stopPropagation()}
        >
          <button
            type="button"
            className="ui-ctx-item"
            disabled={!termCtxMenu.hasSelection}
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
        </div>
      )}

      {acState && acState.items.length > 0 && isPaneFocused && isTabActive && (
        <AutocompletePopup
          items={acState.items}
          selectedIndex={acState.selectedIndex}
          left={acState.left}
          top={acState.top}
          placeAbove={acState.placeAbove}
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

      {isDragOver && !draggingTabId && (
        <div className="pane-drop-overlay">
          <Upload size={26} />
          <strong>
            {isSsh && sessionInfo?.hostId ? t('sftp.dropUpload') : t('sftp.dropInsertPath')}
          </strong>
          {isSsh && sessionInfo?.cwd && <code className="mono-xs">{sessionInfo.cwd}</code>}
        </div>
      )}

      {draggingTabId && onDropTabToSplit && (
        <div
          className="pane-tab-drop-zone"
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
            if (srcId) {
              onDropTabToSplit(srcId, paneId, placement);
            }
          }}
        >
          {tabDropPlacement && (
            <div className={`pane-split-ghost is-${tabDropPlacement}`}>
              <span>
                {tabDropPlacement === 'left'
                  ? t('split.dropLeft')
                  : tabDropPlacement === 'right'
                    ? t('split.dropRight')
                    : tabDropPlacement === 'top'
                      ? t('split.dropTop')
                      : t('split.dropBottom')}
              </span>
            </div>
          )}
        </div>
      )}

      {inlineSftpOpen && isSsh && sessionInfo?.hostId && (
        <InlineSftpDrawer
          hostId={sessionInfo.hostId}
          sessionId={sessionId}
          remoteCwd={sessionInfo.cwd}
          t={t}
          onPopOutFull={() => {
            setInlineSftpOpen(false);
            onOpenSftp?.(sessionInfo.hostId!, sessionId, sessionInfo.cwd);
          }}
          onNotify={onNotify}
          onClose={() => setInlineSftpOpen(false)}
        />
      )}

      {timelineOpen && (
        <div className="pane-blocks-drawer" onMouseDown={(e) => e.stopPropagation()}>
          <div className="conn-log-header">
            <strong>
              {t('pane.timeline')} — {sessionInfo?.title} ({effectiveBlocks.length})
            </strong>
            <button
              type="button"
              className="btn-ghost btn-xs"
              onClick={() => setTimelineOpen(false)}
            >
              <X size={13} />
            </button>
          </div>
          <div className="conn-log-list">
            {effectiveBlocks.length === 0 ? (
              <div className="muted-text">{t('pane.timelineEmpty')}</div>
            ) : (
              [...effectiveBlocks].reverse().map((blk) => (
                <div key={blk.id} className="timeline-row">
                  <div className="timeline-top">
                    <span
                      className={`exit-pill ${blk.exitCode === null ? 'exit-running' : blk.exitCode === 0 ? 'exit-ok' : 'exit-err'}`}
                    >
                      {blk.exitCode === null ? '…' : blk.exitCode}
                    </span>
                    <code className="timeline-cmd" title={blk.command || ''}>
                      {blk.command || '(empty)'}
                    </code>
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
                      <div className="timeline-actions">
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
                            const out = extractBlockOutput(blk.id);
                            void clipboardWriteText(out || blk.command);
                            onNotify?.(t('block.copyOutput'), 'ok');
                          }}
                        >
                          {t('block.copyOutput')}
                        </button>
                        <button
                          type="button"
                          className="btn-ghost btn-xs"
                          title={t('block.exportOutput')}
                          onClick={() => {
                            const out = extractBlockOutput(blk.id) || blk.command;
                            const dest = `~/Downloads/flip-block-${blk.id.slice(0, 8)}.txt`;
                            void exportTextFile(dest, `# ${blk.command}\n\n${out}\n`)
                              .then((n) => onNotify?.(`Saved ${dest} (${n} B)`, 'ok'))
                              .catch((e) => onNotify?.(String(e), 'danger'));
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
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {isSsh && logsOpen && (
        <div className="pane-blocks-drawer" onMouseDown={(e) => e.stopPropagation()}>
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
        </div>
      )}

      {isEnded && (
        <div className="pane-ended-bar">
          <span className="pane-ended-text">
            {sessionState === 'failed'
              ? `[${sessionInfo?.errorPayload?.code ?? 'FAILED'} · ${sessionInfo?.errorPayload?.stage ?? ''}] ${sessionInfo?.error ?? t('pane.failed')}`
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
                <button
                  type="button"
                  className="btn-primary btn-xs"
                  onClick={() => onReconnectSsh(sessionId)}
                >
                  {t('pane.reconnect')}
                </button>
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
              className="statusbar-btn"
              title={sessionInfo?.cwd ? `${t('pane.copyCwd')}: ${sessionInfo.cwd}` : sessionInfo?.title}
              onClick={() => {
                if (sessionInfo?.cwd) {
                  void clipboardWriteText(sessionInfo.cwd);
                  onNotify?.(`${t('pane.copy')}: ${sessionInfo.cwd}`, 'ok');
                }
              }}
            >
              <span className={envTag ? `env-dot env-dot-${envTag}` : `status-dot status-${sessionState}`} />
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
                  <span>Stats</span>
                )}
              </button>
            )}
            {isSsh && (
              <button
                type="button"
                className={`statusbar-btn ${logsOpen ? 'is-active' : ''}`}
                onClick={() => setLogsOpen((v) => !v)}
              >
                <ScrollText size={11} />
                <span>{t('pane.logs')}</span>
              </button>
            )}
          </div>

          <div className="statusbar-group right">
            {mcpClientName && (
              <span className="statusbar-meta" style={{ color: 'var(--ui-mcp)', opacity: 1 }} title={`MCP: ${mcpClientName}`}>
                <Cpu size={11} style={{ verticalAlign: -2, marginRight: 3 }} />
                MCP
              </span>
            )}
            <button
              type="button"
              className={`statusbar-btn ${timelineOpen ? 'is-active' : ''}`}
              title={
                siStatus === 'active'
                  ? t('pane.siActive')
                  : siStatus === 'injecting'
                    ? t('pane.siInjecting')
                    : siStatus === 'disabled'
                      ? t('pane.siDisabled')
                      : t('pane.siUnsupported')
              }
              onClick={() => setTimelineOpen((v) => !v)}
            >
              <span className="env-dot" style={{ background: siDotColor }} />
              <Layers size={11} />
              <span>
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
                  setInlineSftpOpen((v) => !v);
                }}
              >
                <FolderOpen size={11} />
                <span>SFTP</span>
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
                <span>{t('pane.privateMode')}</span>
              </button>
            )}
            {onToggleRecording && !isEnded && !sessionInfo?.privateMode && (
              <button
                type="button"
                className={`statusbar-btn ${sessionInfo?.recordingLogId ? 'is-rec' : ''}`}
                onClick={() => onToggleRecording(sessionId)}
              >
                {sessionInfo?.recordingLogId ? (
                  <>
                    <span className="rec-pulse-dot" />
                    <span>{t('pane.recordStop')}</span>
                  </>
                ) : (
                  <span>{t('pane.recordStart')}</span>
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
