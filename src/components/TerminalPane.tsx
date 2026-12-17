import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Cpu,
  FolderOpen,
  Layers,
  Maximize2,
  Minimize2,
  ScrollText,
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
  ConnectionLogEntry,
  EnvTag,
  PasteConfirmation,
  SessionInfo,
  ThemeDefinition,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  ackTerminalOutput,
  clipboardReadText,
  clipboardWriteText,
  getCommandBlocks,
  openExternalUrl,
  resizeSession,
  sendTerminalInput,
  sessionAttach,
  sessionDetach,
} from '../lib/ipc';
import { buildXtermTheme } from '../lib/theme';

export interface TerminalPaneHandle {
  focus: () => void;
  pasteText: (text: string) => void;
  getRendererMode: () => 'webgl' | 'dom';
  getLineText: (lineIndex: number) => string;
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
  envTag?: EnvTag | null;
  mcpClientName?: string | null;
  searchOpen: boolean;
  settings: AppSettings;
  theme: ThemeDefinition;
  t: (key: I18nKey) => string;
  onFocusPane: (paneId: string) => void;
  onToggleZoom?: () => void;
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
  envTag = null,
  mcpClientName = null,
  searchOpen,
  settings,
  theme,
  t,
  onFocusPane,
  onToggleZoom,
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

  const [activeRenderer, setActiveRenderer] = useState<'webgl' | 'dom'>(
    settings.terminal.renderer,
  );
  const rendererModeRef = useRef<'webgl' | 'dom'>(settings.terminal.renderer);
  const [truncatedBanner, setTruncatedBanner] = useState(false);
  const [logsOpen, setLogsOpen] = useState(false);
  const [timelineOpen, setTimelineOpen] = useState(false);
  const [hydratedBlocks, setHydratedBlocks] = useState<CommandBlock[] | null>(null);
  const [termDims, setTermDims] = useState<{ cols: number; rows: number }>(() => ({
    cols: sessionInfo?.cols ?? 0,
    rows: sessionInfo?.rows ?? 0,
  }));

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
      void sendTerminalInput(sessionId, data);
    });

    const binaryDisposable = term.onBinary((data) => {
      const bytes = new Uint8Array(data.length);
      for (let i = 0; i < data.length; i += 1) {
        bytes[i] = data.charCodeAt(i) & 0xff;
      }
      void sendTerminalInput(sessionId, bytes);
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

      term.write(chunk, () => {
        if (disposed) return;
        unackedBytes += len;
        if (unackedBytes >= ACK_BATCH_BYTES) {
          const toAck = unackedBytes;
          unackedBytes = 0;
          void ackTerminalOutput(sessionId, toAck);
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
      getRendererMode: () => rendererModeRef.current,
      getLineText: (idx: number) =>
        term.buffer.active.getLine(idx)?.translateToString(true) ?? '',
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
      className={`terminal-pane ${isPaneFocused ? 'is-focused' : isSplitPane ? 'is-unfocused-split' : ''}`}
      onMouseDown={() => onFocusPane(paneId)}
      onContextMenu={handleContextMenu}
    >
      {(isSplitPane || isZoomed) && (
        <div className={`pane-micro-hdr ${isPaneFocused ? 'is-focused' : ''}`}>
          <div className="pane-micro-left">
            <span className={envTag ? `env-dot env-dot-${envTag}` : `status-dot status-${sessionState}`} />
            <span>{sessionInfo?.title ?? 'terminal'}</span>
            {sessionInfo?.cwd && <span className="pane-micro-cwd">{sessionInfo.cwd}</span>}
          </div>
          <div className="pane-micro-right">
            {onToggleZoom && (
              <button
                type="button"
                className="micro-action-btn"
                title={isZoomed ? t('tab.unzoomPane') : t('tab.zoomPane')}
                onClick={(e) => {
                  e.stopPropagation();
                  onToggleZoom();
                }}
              >
                {isZoomed ? <Minimize2 size={11} /> : <Maximize2 size={11} />}
                <span>{isZoomed ? t('pane.unzoom') : '⌘⇧↵'}</span>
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
            {isSsh && sessionInfo?.negotiatedKex && (
              <>
                <span className="statusbar-sep" />
                <span className="statusbar-meta" title={`KEX: ${sessionInfo.negotiatedKex}`}>
                  {sessionInfo.negotiatedKex.includes('mlkem') ? 'PQC' : 'SSH'}
                </span>
              </>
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
                className="statusbar-btn"
                onClick={() => onOpenSftp(sessionInfo.hostId!, sessionId, sessionInfo.cwd)}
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
