import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Cpu,
  Download,
  FolderOpen,
  Layers,
  Maximize2,
  Minimize2,
  Radio,
  ScrollText,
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
  PasteConfirmation,
  RemoteHostStats,
  SessionInfo,
  ThemeDefinition,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  ackTerminalOutput,
  clipboardReadText,
  clipboardWriteText,
  exportTextFile,
  getCommandBlocks,
  getSessionHostStats,
  openExternalUrl,
  resizeSession,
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
  getDimensions: () => { cols: number; rows: number };
  getRendererMode: () => 'webgl' | 'dom';
  getLineText: (lineIndex: number) => string;
  getLastBlockOutput: () => string;
  getTotalReceivedBytes: () => number;
  getRecentText: () => string;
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
  envTag?: EnvTag | null;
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
  onNotify?: (text: string, tone?: 'ok' | 'info' | 'warn' | 'danger') => void;
  onRegisterHandle?: (sessionId: string, handle: TerminalPaneHandle | null) => void;
  onFirstOutput?: (sessionId: string) => void;
}

const ACK_BATCH_BYTES = 64 * 1024;
const URL_REGEX = /https?:\/\/[^\s<>"'`)\]]+/g;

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
  envTag = null,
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
        void sendTerminalInput(sessionId, item.insertText);
      }
      termRef.current?.focus();
    },
    [dismissAutocomplete, sessionId],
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

  const receivedBytesRef = useRef(0);
  const recentTextRef = useRef('');
  const firstOutputFiredRef = useRef(false);
  const osc52BlockedNotifiedRef = useRef(false);
  const chunkListenersRef = useRef<Set<(text: string) => void>>(new Set());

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
    let lastCols = 0;
    let lastRows = 0;
    let resizeRaf = 0;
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
      theme: buildXtermTheme(theme),
    });

    const fitAddon = new FitAddon();
    const searchAddon = new SearchAddon();
    term.loadAddon(fitAddon);
    term.loadAddon(searchAddon);
    term.open(host);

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
        void sendTerminalInput(sessionId, data);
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
        void sendTerminalInput(sessionId, bytes);
      }
    });

    const syncFit = () => {
      if (disposed || !host.offsetWidth || !host.offsetHeight) return;
      try {
        fitAddon.fit();
        if (term.cols !== lastCols || term.rows !== lastRows) {
          lastCols = term.cols;
          lastRows = term.rows;
          setTermDims({ cols: term.cols, rows: term.rows });
          void resizeSession(sessionId, term.cols, term.rows);
        }
      } catch {
        // ignore transient layout errors
      }
    };

    const resizeObserver = new ResizeObserver(() => {
      if (resizeRaf) cancelAnimationFrame(resizeRaf);
      resizeRaf = requestAnimationFrame(syncFit);
    });
    resizeObserver.observe(host);

    // Fit synchronously BEFORE attaching the session stream so xterm never renders
    // initial shell/PROMPT_SP bytes at its default 80x24 size before the first layout pass.
    syncFit();
    requestAnimationFrame(syncFit);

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
        if (!disposed && res.snapshot.truncated) {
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
      if (resizeRaf) cancelAnimationFrame(resizeRaf);
      resizeObserver.disconnect();
      dismissAutocomplete();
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
      void sessionDetach(sessionId);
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
          setTermDims({ cols: term.cols, rows: term.rows });
          void resizeSession(sessionId, term.cols, term.rows);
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

  const runSearch = useCallback(
    (direction: 'next' | 'prev', query = searchQuery) => {
      const addon = searchRef.current;
      if (!addon) return;
      if (!query) {
        addon.clearDecorations();
        return;
      }
      const opts = {
        regex: searchRegex,
        caseSensitive: searchCase,
        incremental: direction === 'next',
      };
      if (direction === 'next') {
        addon.findNext(query, opts);
      } else {
        addon.findPrevious(query, opts);
      }
    },
    [searchQuery, searchRegex, searchCase],
  );

  const handleCloseSearch = () => {
    searchRef.current?.clearDecorations();
    onCloseSearch();
    termRef.current?.focus();
  };

  const handleContextMenu = (e: React.MouseEvent) => {
    if (settings.terminal.rightClickPaste) {
      e.preventDefault();
      void handlePasteFromClipboard();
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

  return (
    <div
      className={`terminal-pane ${isPaneFocused ? 'is-focused' : isSplitPane ? 'is-unfocused-split' : ''} ${isBroadcastTarget ? 'is-broadcast-target' : ''}`}
      onMouseDown={() => onFocusPane(paneId)}
      onContextMenu={handleContextMenu}
    >
      {(isSplitPane || isZoomed || broadcastMode !== 'off') && (
        <div className={`pane-micro-hdr ${isPaneFocused ? 'is-focused' : ''} ${isBroadcastTarget ? 'is-broadcast' : ''}`}>
          <div className="pane-micro-left">
            <span className={envTag ? `env-dot env-dot-${envTag}` : `status-dot status-${sessionState}`} />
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
        <div className="pane-banner pane-banner-info">
          <span>
            {sessionInfo?.connectionStage === 'reconnecting'
              ? `${t('pane.reconnecting')} (#${sessionInfo.reconnectAttempt}/5)…`
              : `${t('pane.connecting')} ${sessionInfo?.shell ?? ''} (${sessionInfo?.connectionStage ?? 'resolving'})…`}
          </span>
          <div className="pane-ended-actions">
            <button
              className="pane-banner-btn"
              onClick={() => setLogsOpen((v) => !v)}
            >
              {t('pane.logs')} ({connectionLogs.length})
            </button>
            <button
              className="pane-banner-btn"
              onClick={() => onClosePane(paneId)}
            >
              {t('pane.cancelConnect')}
            </button>
          </div>
        </div>
      )}

      {searchOpen && isPaneFocused && (
        <div className="pane-search-bar" onMouseDown={(e) => e.stopPropagation()}>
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
          <button
            className={`search-toggle ${searchCase ? 'active' : ''}`}
            title={t('pane.searchCase')}
            onClick={() => {
              const next = !searchCase;
              setSearchCase(next);
              searchRef.current?.findNext(searchQuery, {
                regex: searchRegex,
                caseSensitive: next,
              });
            }}
          >
            Aa
          </button>
          <button
            className={`search-toggle ${searchRegex ? 'active' : ''}`}
            title={t('pane.searchRegex')}
            onClick={() => {
              const next = !searchRegex;
              setSearchRegex(next);
              searchRef.current?.findNext(searchQuery, {
                regex: next,
                caseSensitive: searchCase,
              });
            }}
          >
            .*
          </button>
          <button
            className="search-nav-btn"
            title={t('pane.searchPrev')}
            onClick={() => runSearch('prev')}
          >
            ↑
          </button>
          <button
            className="search-nav-btn"
            title={t('pane.searchNext')}
            onClick={() => runSearch('next')}
          >
            ↓
          </button>
          <button className="search-nav-btn" title={t('pane.close')} onClick={handleCloseSearch}>
            <X size={12} />
          </button>
        </div>
      )}

      <div
        className="terminal-host"
        ref={containerRef}
        onPaste={(e) => {
          e.preventDefault();
        }}
      />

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

      {isDragOver && (
        <div className="pane-drop-overlay">
          <Upload size={26} />
          <strong>
            {isSsh && sessionInfo?.hostId ? t('sftp.dropUpload') : t('sftp.dropInsertPath')}
          </strong>
          {isSsh && sessionInfo?.cwd && <code className="mono-xs">{sessionInfo.cwd}</code>}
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
                  <span
                    className={`exit-pill ${blk.exitCode === null ? 'exit-running' : blk.exitCode === 0 ? 'exit-ok' : 'exit-err'}`}
                  >
                    {blk.exitCode === null ? '…' : blk.exitCode}
                  </span>
                  <code className="timeline-cmd">{blk.command || '(empty)'}</code>
                  <span className="muted-text timeline-meta">
                    {blk.cwd || ''} · {blk.durationMs}ms
                  </span>
                  {!blk.secretFiltered && blk.command && (
                    <div className="sftp-row-actions">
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
                          void sendTerminalInput(sessionId, `${blk.command}\n`);
                          termRef.current?.focus();
                        }}
                      >
                        {t('pane.rerun')}
                      </button>
                    </div>
                  )}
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
              <span>{sessionInfo?.cwd || sessionInfo?.shell || sessionInfo?.title || 'shell'}</span>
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
                  <span>
                    CPU {hostStats.cpuUsagePct !== null ? `${Math.round(hostStats.cpuUsagePct)}%` : '—'}
                    {hostStats.memUsedMib !== null && hostStats.memTotalMib !== null
                      ? ` · MEM ${(hostStats.memUsedMib / 1024).toFixed(1)}/${(hostStats.memTotalMib / 1024).toFixed(0)}G`
                      : ''}
                    {hostStats.diskRootPct !== null ? ` · / ${hostStats.diskRootPct}%` : ''}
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
            {onToggleRecording && !isEnded && (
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
