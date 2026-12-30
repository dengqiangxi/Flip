import { ignoreRowKey } from '../lib/inputHygiene';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  CirclePlay,
  Columns2,
  Download,
  FolderOpen,
  Pencil,
  Play,
  Pause,
  RefreshCw,
  RotateCcw,
  Search,
  Terminal as TermIcon,
  Trash2,
  X,
} from 'lucide-react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import type {
  FlipErrorPayload,
  RecordingEvent,
  RecordingGroupRecord,
  RecordingIndexEntry,
  RecordingIndexResult,
  SessionLogRecord,
  SplitRecordingLayoutNode,
  ThemeDefinition,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { Dialog } from './ui/Dialog';
import { IconButton } from './ui/Controls';
import {
  deleteEmptySessionLogs,
  deleteRecordingGroup,
  deleteSessionLog,
  exportRecordingGroupHtml,
  exportSessionLogAsciicast,
  listRecordingGroups,
  listSessionLogs,
  readSessionLogEvents,
  readSessionLogIndex,
  renameRecordingGroup,
  renameSessionLog,
} from '../lib/ipc';
import {
  formatBytes,
  formatDateTime,
  formatDurationBetween,
  formatElapsedMs,
  formatSmartDateTime,
} from '../lib/format';
import { buildXtermTheme } from '../lib/theme';

interface SessionLogsViewProps {
  dataDir: string;
  theme: ThemeDefinition;
  t: (key: I18nKey) => string;
}

type LogsFilter = 'all' | 'split' | 'nonEmpty' | 'ssh' | 'local' | 'recording';

type ListItem =
  | { kind: 'group'; group: RecordingGroupRecord; startedAtMs: number }
  | { kind: 'single'; log: SessionLogRecord; startedAtMs: number };

interface LoadedPaneTrack {
  log: SessionLogRecord;
  offsetMs: number;
  cols: number;
  rows: number;
  events: RecordingEvent[];
  entries: RecordingIndexEntry[];
  incomplete: boolean;
}

interface MergedMarker {
  elapsedMs: number;
  hostLabel: string;
  kind: string;
  command?: string | null;
  cwd?: string | null;
  cols?: number | null;
  rows?: number | null;
  frameSeq: number;
}

interface LoadedSplitGroup {
  group: RecordingGroupRecord;
  layout: SplitRecordingLayoutNode;
  tracks: LoadedPaneTrack[];
  trackById: Map<string, LoadedPaneTrack>;
  totalDurationMs: number;
  markers: MergedMarker[];
  incomplete: boolean;
}

function kindLabel(kind: string | undefined, hostLabel: string, t: (k: I18nKey) => string): string {
  const k = (kind || '').toLowerCase();
  if (k === 'ssh' || hostLabel.includes('@')) return t('logs.kindSsh');
  if (k === 'mosh') return 'Mosh';
  if (k === 'container') return 'Container';
  if (k === 'serial') return 'Serial';
  return t('logs.kindLocal');
}

function isSshLog(log: SessionLogRecord): boolean {
  const k = (log.sessionKind || '').toLowerCase();
  return k === 'ssh' || k === 'mosh' || log.hostLabel.includes('@');
}

function parseStartMs(log: SessionLogRecord): number {
  if (log.startedAtMs && log.startedAtMs > 0) return log.startedAtMs;
  const sec = Number(log.startedAt);
  if (Number.isFinite(sec) && sec > 0) return sec * 1000;
  const parsed = Date.parse(log.startedAt);
  return Number.isFinite(parsed) ? parsed : 0;
}

function buildFallbackSplitLayout(panes: SessionLogRecord[]): SplitRecordingLayoutNode {
  if (panes.length <= 1) {
    return { kind: 'pane', logId: panes[0]?.id, title: panes[0]?.hostLabel || 'pane' };
  }
  const mid = Math.ceil(panes.length / 2);
  return {
    kind: 'split',
    direction: 'horizontal',
    ratio: Number((mid / panes.length).toFixed(3)),
    first: buildFallbackSplitLayout(panes.slice(0, mid)),
    second: buildFallbackSplitLayout(panes.slice(mid)),
  };
}

function pruneAndCollectLayout(
  node: SplitRecordingLayoutNode,
  validIds: Set<string>,
  seen: Set<string>,
): SplitRecordingLayoutNode | null {
  if (node.kind === 'split' && node.first && node.second) {
    const a = pruneAndCollectLayout(node.first, validIds, seen);
    const b = pruneAndCollectLayout(node.second, validIds, seen);
    if (a && b) {
      return {
        kind: 'split',
        direction: node.direction === 'vertical' ? 'vertical' : 'horizontal',
        ratio: node.ratio ?? 0.5,
        first: a,
        second: b,
      };
    }
    return a ?? b;
  }
  const lid = node.logId || '';
  if (!lid || !validIds.has(lid) || seen.has(lid)) return null;
  seen.add(lid);
  return node;
}

function parseGroupLayout(group: RecordingGroupRecord): SplitRecordingLayoutNode {
  const validIds = new Set(group.panes.map((p) => p.id));
  const seen = new Set<string>();
  let root: SplitRecordingLayoutNode | null = null;
  try {
    const parsed = JSON.parse(group.layoutJson) as SplitRecordingLayoutNode;
    if (parsed && (parsed.kind === 'pane' || parsed.kind === 'split')) {
      root = pruneAndCollectLayout(parsed, validIds, seen);
    }
  } catch {
    // Fall back to balanced horizontal layout
  }
  for (const p of group.panes) {
    if (seen.has(p.id)) continue;
    const leaf: SplitRecordingLayoutNode = { kind: 'pane', logId: p.id, title: p.hostLabel };
    root = root
      ? { kind: 'split', direction: 'horizontal', ratio: 0.5, first: root, second: leaf }
      : leaf;
  }
  return root ?? buildFallbackSplitLayout(group.panes);
}

interface SplitPlaybackPaneProps {
  logId: string;
  title: string;
  sessionKind?: string;
  theme: ThemeDefinition;
  t: (k: I18nKey) => string;
  onRegister: (logId: string, term: Terminal | null) => void;
}

const SplitPlaybackPane: React.FC<SplitPlaybackPaneProps> = ({
  logId,
  title,
  sessionKind,
  theme,
  t,
  onRegister,
}) => {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const themeRef = useRef(theme);
  themeRef.current = theme;

  useEffect(() => {
    const el = hostRef.current;
    if (!el) return;
    const term = new Terminal({
      disableStdin: true,
      cursorBlink: false,
      fontFamily: 'SF Mono, Menlo, Monaco, monospace',
      fontSize: 11.5,
      scrollback: 6000,
      theme: buildXtermTheme(themeRef.current),
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el);
    try {
      fit.fit();
    } catch {
      // Initial layout may still be 0x0
    }
    termRef.current = term;
    onRegister(logId, term);

    let rafId = 0;
    const ro = new ResizeObserver(() => {
      cancelAnimationFrame(rafId);
      rafId = requestAnimationFrame(() => {
        try {
          fit.fit();
        } catch {
          // Ignore fit on hidden container
        }
      });
    });
    ro.observe(el);

    return () => {
      cancelAnimationFrame(rafId);
      ro.disconnect();
      onRegister(logId, null);
      term.dispose();
      termRef.current = null;
    };
  }, [logId, onRegister]);

  useEffect(() => {
    if (termRef.current) {
      termRef.current.options.theme = buildXtermTheme(theme);
    }
  }, [theme]);

  const ssh = (sessionKind || '').toLowerCase() === 'ssh' || title.includes('@');
  return (
    <div className="logs-split-cell">
      <div className="logs-split-cell-head">
        <strong className="truncate" title={title}>
          {title}
        </strong>
        <span className={`logs-kind-tag ${ssh ? 'is-ssh' : 'is-local'}`}>
          {kindLabel(sessionKind, title, t)}
        </span>
      </div>
      <div className="logs-split-cell-term" ref={hostRef} />
    </div>
  );
};

interface SplitPlaybackTreeProps {
  node: SplitRecordingLayoutNode;
  trackById: Map<string, LoadedPaneTrack>;
  theme: ThemeDefinition;
  t: (k: I18nKey) => string;
  onRegister: (logId: string, term: Terminal | null) => void;
}

const SplitPlaybackTree: React.FC<SplitPlaybackTreeProps> = ({
  node,
  trackById,
  theme,
  t,
  onRegister,
}) => {
  if (node.kind === 'split' && node.first && node.second) {
    const ratio = Math.min(0.85, Math.max(0.15, node.ratio ?? 0.5));
    const cls = node.direction === 'vertical' ? 'is-vertical' : 'is-horizontal';
    return (
      <div className={`logs-split-branch ${cls}`}>
        <div style={{ flex: ratio, display: 'flex', minWidth: 0, minHeight: 0 }}>
          <SplitPlaybackTree
            node={node.first}
            trackById={trackById}
            theme={theme}
            t={t}
            onRegister={onRegister}
          />
        </div>
        <div style={{ flex: 1 - ratio, display: 'flex', minWidth: 0, minHeight: 0 }}>
          <SplitPlaybackTree
            node={node.second}
            trackById={trackById}
            theme={theme}
            t={t}
            onRegister={onRegister}
          />
        </div>
      </div>
    );
  }
  const lid = node.logId || '';
  const tr = trackById.get(lid);
  return (
    <div style={{ flex: 1, display: 'flex', minWidth: 0, minHeight: 0 }}>
      <SplitPlaybackPane
        logId={lid}
        title={tr?.log.hostLabel || node.title || 'pane'}
        sessionKind={tr?.log.sessionKind}
        theme={theme}
        t={t}
        onRegister={onRegister}
      />
    </div>
  );
};

export const SessionLogsView: React.FC<SessionLogsViewProps> = ({ dataDir, theme, t }) => {
  const [logs, setLogs] = useState<SessionLogRecord[]>([]);
  const [groups, setGroups] = useState<RecordingGroupRecord[]>([]);
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});
  const [focusedRowKey, setFocusedRowKey] = useState<string | null>(null);
  const logsListRef = useRef<HTMLDivElement | null>(null);

  // Single-pane selection state
  const [selectedId, setSelectedId] = useState<string>('');
  const [indexData, setIndexData] = useState<RecordingIndexResult | null>(null);
  const [events, setEvents] = useState<RecordingEvent[]>([]);
  const [incomplete, setIncomplete] = useState(false);
  const [cursorIdx, setCursorIdx] = useState<number>(0);
  const [hasMoreFrames, setHasMoreFrames] = useState<number | null>(null);

  // Split-group synchronized playback state
  const [activeGroup, setActiveGroup] = useState<LoadedSplitGroup | null>(null);
  const [groupMasterMs, setGroupMasterMs] = useState<number>(0);
  const groupMasterMsRef = useRef<number>(0);
  const groupCursorsRef = useRef<Map<string, number>>(new Map());
  const groupTermsRef = useRef<Map<string, Terminal>>(new Map());
  const groupRafRef = useRef<number>(0);
  const groupLastWallRef = useRef<number>(0);
  const groupLastUiSyncRef = useRef<number>(0);

  const [searchQuery, setSearchQuery] = useState('');
  const [filterMode, setFilterMode] = useState<LogsFilter>('all');

  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<number>(1);
  const [markerFilter, setMarkerFilter] = useState('');

  const [exportModal, setExportModal] = useState<
    | { kind: 'single'; log: SessionLogRecord; destPath: string }
    | { kind: 'group'; group: RecordingGroupRecord; destPath: string }
    | null
  >(null);
  const [renameModal, setRenameModal] = useState<
    | { kind: 'single'; log: SessionLogRecord; value: string }
    | { kind: 'group'; group: RecordingGroupRecord; value: string }
    | null
  >(null);
  const [deleteTarget, setDeleteTarget] = useState<
    | { kind: 'single'; log: SessionLogRecord }
    | { kind: 'group'; group: RecordingGroupRecord }
    | null
  >(null);
  const [cleanEmptyOpen, setCleanEmptyOpen] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);

  const termHostRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const themeRef = useRef(theme);
  themeRef.current = theme;
  const playTimerRef = useRef<number | null>(null);
  const loadGenRef = useRef<number>(0);

  const isGroupMode = Boolean(activeGroup);

  const refresh = useCallback(async () => {
    try {
      const [logList, groupList] = await Promise.all([listSessionLogs(), listRecordingGroups()]);
      setLogs(logList);
      setGroups(groupList);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (isGroupMode) return;
    const host = termHostRef.current;
    if (!host) return;
    const term = new Terminal({
      disableStdin: true,
      cursorBlink: false,
      fontFamily: 'SF Mono, Menlo, Monaco, monospace',
      fontSize: 12,
      scrollback: 10000,
      theme: buildXtermTheme(themeRef.current),
    });
    term.open(host);
    termRef.current = term;
    return () => {
      if (playTimerRef.current !== null) window.clearTimeout(playTimerRef.current);
      term.dispose();
      termRef.current = null;
    };
  }, [isGroupMode]);

  useEffect(() => {
    if (termRef.current) {
      termRef.current.options.theme = buildXtermTheme(theme);
    }
  }, [theme]);

  // Keep single-pane terminal dimensions in sync when switching from split group -> single log
  useEffect(() => {
    if (isGroupMode || !indexData || !termRef.current) return;
    termRef.current.resize(indexData.header.term.cols || 120, indexData.header.term.rows || 34);
  }, [isGroupMode, indexData]);

  const stopPlaybackTimer = () => {
    if (playTimerRef.current !== null) {
      window.clearTimeout(playTimerRef.current);
      playTimerRef.current = null;
    }
    if (groupRafRef.current) {
      cancelAnimationFrame(groupRafRef.current);
      groupRafRef.current = 0;
    }
  };

  useEffect(() => stopPlaybackTimer, []);

  const applyEventToTarget = (term: Terminal | undefined, ev: RecordingEvent, allowResize: boolean) => {
    if (!term) return;
    if (ev.kind === 'o') {
      term.write(ev.data);
    } else if (allowResize && ev.kind === 'r') {
      const [c, r] = ev.data.split('x').map(Number);
      if (c > 1 && r > 0) term.resize(c, r);
    }
  };

  const replaySinglePaneInGroup = useCallback(
    (track: LoadedPaneTrack, targetMs: number) => {
      const term = groupTermsRef.current.get(track.log.id);
      if (!term) return;
      term.reset();
      let c = 0;
      while (c < track.events.length) {
        const ev = track.events[c];
        if (track.offsetMs + ev.elapsedMs > targetMs) break;
        if (ev.kind === 'o') term.write(ev.data);
        c += 1;
      }
      groupCursorsRef.current.set(track.log.id, c);
    },
    [],
  );

  const handleRegisterGroupPane = useCallback(
    (logId: string, term: Terminal | null) => {
      if (term) {
        groupTermsRef.current.set(logId, term);
        const tr = activeGroup?.trackById.get(logId);
        if (tr && groupMasterMsRef.current > 0) {
          replaySinglePaneInGroup(tr, groupMasterMsRef.current);
        }
      } else {
        groupTermsRef.current.delete(logId);
      }
    },
    [activeGroup, replaySinglePaneInGroup],
  );

  const loadLog = async (log: SessionLogRecord) => {
    const gen = ++loadGenRef.current;
    stopPlaybackTimer();
    setPlaying(false);
    setErrorMsg(null);
    setInfoMsg(null);
    setActiveGroup(null);
    setSelectedId(log.id);
    setCursorIdx(0);
    setHasMoreFrames(null);
    try {
      const [idx, slice] = await Promise.all([
        readSessionLogIndex(log.id),
        readSessionLogEvents(log.id, null, null, 32),
      ]);
      if (loadGenRef.current !== gen) return;
      setIndexData(idx);
      setEvents(slice.events);
      setIncomplete(slice.incomplete);
      setHasMoreFrames(slice.nextFrameSeq);
      const term = termRef.current;
      if (term) {
        term.reset();
        term.resize(idx.header.term.cols || 120, idx.header.term.rows || 34);
      }
    } catch (err) {
      if (loadGenRef.current !== gen) return;
      setIndexData(null);
      setEvents([]);
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const loadGroup = async (group: RecordingGroupRecord) => {
    const gen = ++loadGenRef.current;
    stopPlaybackTimer();
    setPlaying(false);
    setErrorMsg(null);
    setInfoMsg(null);
    setSelectedId('');
    setIndexData(null);
    setEvents([]);
    setGroupMasterMs(0);
    groupMasterMsRef.current = 0;
    groupCursorsRef.current.clear();

    try {
      const minStartMs = Math.min(...group.panes.map(parseStartMs));
      const loadedTracks: LoadedPaneTrack[] = await Promise.all(
        group.panes.map(async (pane) => {
          const idx = await readSessionLogIndex(pane.id);
          const allEvs: RecordingEvent[] = [];
          let nextSeq: number | null = 0;
          let inc = idx.incomplete;
          let loops = 0;
          while (nextSeq !== null && loops < 32) {
            loops += 1;
            const slice = await readSessionLogEvents(pane.id, nextSeq, null, 64);
            allEvs.push(...slice.events);
            inc = inc || slice.incomplete;
            nextSeq = slice.nextFrameSeq;
          }
          if (nextSeq !== null) {
            inc = true;
          }
          const offsetMs = Math.max(0, parseStartMs(pane) - minStartMs);
          return {
            log: pane,
            offsetMs,
            cols: idx.header.term.cols || 100,
            rows: idx.header.term.rows || 30,
            events: allEvs,
            entries: idx.entries,
            incomplete: inc,
          };
        }),
      );
      if (loadGenRef.current !== gen) return;

      const trackById = new Map(loadedTracks.map((tr) => [tr.log.id, tr]));
      let totalDurationMs = 1000;
      const mergedMarkers: MergedMarker[] = [];
      let anyIncomplete = false;
      for (const tr of loadedTracks) {
        if (tr.incomplete) anyIncomplete = true;
        const lastMs = tr.events.length > 0 ? tr.events[tr.events.length - 1].elapsedMs : 0;
        totalDurationMs = Math.max(totalDurationMs, tr.offsetMs + lastMs);
        for (const e of tr.entries) {
          if (e.kind === 'marker' || e.kind === 'resize') {
            mergedMarkers.push({
              elapsedMs: tr.offsetMs + e.elapsedMs,
              hostLabel: tr.log.hostLabel,
              kind: e.kind,
              command: e.command,
              cwd: e.cwd,
              cols: e.cols,
              rows: e.rows,
              frameSeq: e.frameSeq,
            });
          }
        }
      }
      mergedMarkers.sort((a, b) => a.elapsedMs - b.elapsedMs);

      const loaded: LoadedSplitGroup = {
        group,
        layout: parseGroupLayout(group),
        tracks: loadedTracks,
        trackById,
        totalDurationMs,
        markers: mergedMarkers,
        incomplete: anyIncomplete,
      };
      setActiveGroup(loaded);
      for (const tr of loadedTracks) {
        groupCursorsRef.current.set(tr.log.id, 0);
        groupTermsRef.current.get(tr.log.id)?.reset();
      }
    } catch (err) {
      if (loadGenRef.current !== gen) return;
      setActiveGroup(null);
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  // Single-pane playback loop
  useEffect(() => {
    if (isGroupMode) return;
    stopPlaybackTimer();
    if (!playing || cursorIdx >= events.length) {
      if (playing && cursorIdx >= events.length) setPlaying(false);
      return;
    }
    const ev = events[cursorIdx];
    const delayMs = Math.min(800, Math.max(4, Math.round((ev.deltaSecs * 1000) / speed)));
    playTimerRef.current = window.setTimeout(() => {
      applyEventToTarget(termRef.current ?? undefined, ev, true);
      setCursorIdx((i) => i + 1);
    }, delayMs);
    return stopPlaybackTimer;
  }, [isGroupMode, playing, cursorIdx, events, speed]);

  // Synchronized multi-pane master clock loop
  useEffect(() => {
    if (!isGroupMode || !activeGroup) return;
    if (!playing) {
      if (groupRafRef.current) {
        cancelAnimationFrame(groupRafRef.current);
        groupRafRef.current = 0;
      }
      return;
    }
    groupLastWallRef.current = 0;
    groupLastUiSyncRef.current = 0;

    const tick = (now: number) => {
      const dt = groupLastWallRef.current ? Math.min(80, now - groupLastWallRef.current) : 16;
      groupLastWallRef.current = now;
      let nextMs = Math.min(activeGroup.totalDurationMs, groupMasterMsRef.current + dt * speed);

      // Compress long idle silences (> 1.4s with zero events on any pane) so cluster replays stay brisk
      let earliestPending = Number.POSITIVE_INFINITY;
      for (const tr of activeGroup.tracks) {
        const cur = groupCursorsRef.current.get(tr.log.id) ?? 0;
        if (cur < tr.events.length) {
          const evAbs = tr.offsetMs + tr.events[cur].elapsedMs;
          if (evAbs < earliestPending) earliestPending = evAbs;
        }
      }
      if (Number.isFinite(earliestPending) && earliestPending - nextMs > 1400) {
        nextMs = Math.max(nextMs, earliestPending - 220);
      }

      groupMasterMsRef.current = nextMs;
      for (const tr of activeGroup.tracks) {
        const term = groupTermsRef.current.get(tr.log.id);
        let cur = groupCursorsRef.current.get(tr.log.id) ?? 0;
        while (cur < tr.events.length) {
          const ev = tr.events[cur];
          if (tr.offsetMs + ev.elapsedMs > nextMs) break;
          if (ev.kind === 'o') term?.write(ev.data);
          cur += 1;
        }
        groupCursorsRef.current.set(tr.log.id, cur);
      }

      if (now - groupLastUiSyncRef.current >= 50 || nextMs >= activeGroup.totalDurationMs) {
        groupLastUiSyncRef.current = now;
        setGroupMasterMs(Math.round(nextMs));
      }

      if (nextMs >= activeGroup.totalDurationMs) {
        setPlaying(false);
        groupRafRef.current = 0;
        return;
      }
      groupRafRef.current = requestAnimationFrame(tick);
    };

    groupRafRef.current = requestAnimationFrame(tick);
    return () => {
      if (groupRafRef.current) {
        cancelAnimationFrame(groupRafRef.current);
        groupRafRef.current = 0;
      }
    };
  }, [isGroupMode, activeGroup, playing, speed]);

  const handleScrubSingle = (targetIdx: number) => {
    stopPlaybackTimer();
    setPlaying(false);
    const term = termRef.current;
    if (!term) return;
    term.reset();
    if (indexData) {
      term.resize(indexData.header.term.cols || 120, indexData.header.term.rows || 34);
    }
    const clamped = Math.max(0, Math.min(events.length, targetIdx));
    for (let i = 0; i < clamped; i += 1) {
      applyEventToTarget(term, events[i], true);
    }
    setCursorIdx(clamped);
  };

  const handleScrubGroup = (targetMs: number) => {
    if (!activeGroup) return;
    stopPlaybackTimer();
    setPlaying(false);
    const clamped = Math.max(0, Math.min(activeGroup.totalDurationMs, targetMs));
    groupMasterMsRef.current = clamped;
    setGroupMasterMs(Math.round(clamped));
    for (const tr of activeGroup.tracks) {
      replaySinglePaneInGroup(tr, clamped);
    }
  };

  const handleSeekIndexEntry = async (entry: RecordingIndexEntry) => {
    if (!selectedId) return;
    const gen = ++loadGenRef.current;
    stopPlaybackTimer();
    setPlaying(false);
    setErrorMsg(null);
    try {
      const slice = await readSessionLogEvents(
        selectedId,
        entry.frameSeq,
        entry.fileOffset,
        32,
      );
      if (loadGenRef.current !== gen) return;
      setEvents(slice.events);
      setHasMoreFrames(slice.nextFrameSeq);
      setCursorIdx(0);
      const term = termRef.current;
      if (term) {
        term.reset();
        if (entry.cols && entry.rows) {
          term.resize(entry.cols, entry.rows);
        }
        const preview = Math.min(slice.events.length, 20);
        for (let i = 0; i < preview; i += 1) {
          applyEventToTarget(term, slice.events[i], true);
        }
        setCursorIdx(preview);
      }
      setInfoMsg(`${t('logs.frame')} #${entry.frameSeq} · ${formatElapsedMs(entry.elapsedMs)}`);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleExport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!exportModal) return;
    setErrorMsg(null);
    try {
      if (exportModal.kind === 'group') {
        const bytes = await exportRecordingGroupHtml(exportModal.group.id, exportModal.destPath);
        setInfoMsg(`Exported split HTML (${formatBytes(bytes)}) → ${exportModal.destPath}`);
      } else {
        const bytes = await exportSessionLogAsciicast(exportModal.log.id, exportModal.destPath);
        setInfoMsg(`Exported asciicast v3 (${formatBytes(bytes)}) → ${exportModal.destPath}`);
      }
      setExportModal(null);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleRename = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!renameModal || !renameModal.value.trim()) return;
    setErrorMsg(null);
    try {
      if (renameModal.kind === 'group') {
        const updated = await renameRecordingGroup(renameModal.group.id, renameModal.value.trim());
        setGroups((prev) => prev.map((g) => (g.id === updated.id ? updated : g)));
        if (activeGroup?.group.id === updated.id) {
          setActiveGroup((prev) => (prev ? { ...prev, group: updated } : prev));
        }
      } else {
        const updated = await renameSessionLog(renameModal.log.id, renameModal.value.trim());
        setLogs((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
      }
      setRenameModal(null);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    const target = deleteTarget;
    setDeleteTarget(null);
    try {
      if (target.kind === 'group') {
        await deleteRecordingGroup(target.group.id);
        if (activeGroup?.group.id === target.group.id) {
          stopPlaybackTimer();
          setPlaying(false);
          setActiveGroup(null);
        }
      } else {
        await deleteSessionLog(target.log.id);
        if (selectedId === target.log.id) {
          setSelectedId('');
          setIndexData(null);
          setEvents([]);
          termRef.current?.reset();
        }
        if (activeGroup?.trackById.has(target.log.id)) {
          stopPlaybackTimer();
          setPlaying(false);
          setActiveGroup(null);
        }
      }
      await refresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleCleanEmpty = async () => {
    setCleanEmptyOpen(false);
    setErrorMsg(null);
    try {
      const count = await deleteEmptySessionLogs();
      setInfoMsg(`${t('logs.cleanEmptyDone')}: ${count}`);
      if (
        selectedId &&
        logs.some((l) => l.id === selectedId && l.commandCount === 0 && l.status !== 'recording')
      ) {
        setSelectedId('');
        setIndexData(null);
        setEvents([]);
        termRef.current?.reset();
      }
      if (
        activeGroup &&
        activeGroup.group.status !== 'recording' &&
        activeGroup.group.totalCommandCount === 0
      ) {
        stopPlaybackTimer();
        setPlaying(false);
        setActiveGroup(null);
      }
      await refresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const groupedLogIdSet = useMemo(() => {
    const s = new Set<string>();
    for (const g of groups) {
      for (const p of g.panes) s.add(p.id);
    }
    return s;
  }, [groups]);

  const emptyCleanableCount = useMemo(() => {
    const standaloneEmpty = logs.filter(
      (l) => !groupedLogIdSet.has(l.id) && l.status !== 'recording' && l.commandCount === 0,
    ).length;
    const emptyGroupPanes = groups
      .filter((g) => g.status !== 'recording' && g.totalCommandCount === 0)
      .reduce((acc, g) => acc + g.paneCount, 0);
    return standaloneEmpty + emptyGroupPanes;
  }, [logs, groups, groupedLogIdSet]);

  const visibleItems = useMemo<ListItem[]>(() => {
    const q = searchQuery.trim().toLowerCase();
    const combined: ListItem[] = [
      ...groups.map((group) => ({
        kind: 'group' as const,
        group,
        startedAtMs: group.startedAtMs || parseStartMs(group.panes[0] ?? ({ startedAt: group.startedAt } as SessionLogRecord)),
      })),
      ...logs
        .filter((l) => !groupedLogIdSet.has(l.id))
        .map((log) => ({
          kind: 'single' as const,
          log,
          startedAtMs: parseStartMs(log),
        })),
    ];

    combined.sort((a, b) => b.startedAtMs - a.startedAtMs);

    return combined.filter((item) => {
      if (item.kind === 'group') {
        const g = item.group;
        if (filterMode === 'nonEmpty' && g.totalCommandCount === 0) return false;
        if (filterMode === 'ssh' && !g.panes.some(isSshLog)) return false;
        if (filterMode === 'local' && !g.panes.some((p) => !isSshLog(p))) return false;
        if (filterMode === 'recording' && g.status !== 'recording') return false;
        if (!q) return true;
        return (
          g.title.toLowerCase().includes(q) ||
          formatDateTime(g.startedAt).includes(q) ||
          g.panes.some(
            (p) =>
              p.hostLabel.toLowerCase().includes(q) ||
              (p.lastCwd ?? '').toLowerCase().includes(q) ||
              (p.commandPreview ?? '').toLowerCase().includes(q),
          )
        );
      } else {
        const log = item.log;
        if (filterMode === 'split') return false;
        if (filterMode === 'nonEmpty' && log.commandCount === 0) return false;
        if (filterMode === 'ssh' && !isSshLog(log)) return false;
        if (filterMode === 'local' && isSshLog(log)) return false;
        if (filterMode === 'recording' && log.status !== 'recording') return false;
        if (!q) return true;
        return (
          log.hostLabel.toLowerCase().includes(q) ||
          (log.lastCwd ?? '').toLowerCase().includes(q) ||
          (log.commandPreview ?? '').toLowerCase().includes(q) ||
          log.fileName.toLowerCase().includes(q) ||
          formatDateTime(log.startedAt).includes(q)
        );
      }
    });
  }, [groups, logs, groupedLogIdSet, searchQuery, filterMode]);

  const filteredSingleEntries = (indexData?.entries ?? []).filter((entry) => {
    if (!markerFilter.trim()) return true;
    const q = markerFilter.trim().toLowerCase();
    return (
      (entry.command ?? '').toLowerCase().includes(q) ||
      (entry.cwd ?? '').toLowerCase().includes(q) ||
      entry.kind.toLowerCase().includes(q)
    );
  });

  const filteredGroupMarkers = (activeGroup?.markers ?? []).filter((entry) => {
    if (!markerFilter.trim()) return true;
    const q = markerFilter.trim().toLowerCase();
    return (
      (entry.command ?? '').toLowerCase().includes(q) ||
      entry.hostLabel.toLowerCase().includes(q) ||
      (entry.cwd ?? '').toLowerCase().includes(q) ||
      entry.kind.toLowerCase().includes(q)
    );
  });

  const statusText = (st: string) => {
    if (st === 'recording') return t('logs.statusRecording');
    if (st === 'incomplete') return t('logs.statusIncomplete');
    return t('logs.statusCompleted');
  };

  const canPlay = isGroupMode
    ? Boolean(activeGroup && activeGroup.tracks.some((tr) => tr.events.length > 0))
    : events.length > 0;
  const hasRecordings = logs.length > 0 || groups.length > 0;
  const showPlayer = Boolean(activeGroup || selectedId);
  const markerCount = isGroupMode ? filteredGroupMarkers.length : filteredSingleEntries.length;

  return (
    <div className="page-shell workbench-page logs-page">
      <div className="page-header">
        <h2 title={t('logs.title')}>{t('nav.logs')}</h2>
        <div className="page-header-actions">
          {emptyCleanableCount > 0 && (
            <button
              type="button"
              className="btn-ghost btn-xs"
              onClick={() => setCleanEmptyOpen(true)}
            >
              <Trash2 size={14} /> {t('logs.cleanEmpty')} ({emptyCleanableCount})
            </button>
          )}
          <button type="button" className="btn-ghost btn-xs" onClick={() => void refresh()}>
            <RefreshCw size={14} /> {t('sftp.refresh')}
          </button>
        </div>
      </div>

      {errorMsg && <div className="banner-error" role="alert">{errorMsg}</div>}
      {infoMsg && <div className="banner-info" role="status">{infoMsg}</div>}

      <div className={`logs-layout${hasRecordings ? '' : ' is-empty'}`}>
        {/* Left: Unified Split-Group + Standalone Recordings List */}
        <section className="logs-list-pane">
          <div className="logs-list-toolbar">
            <div className="logs-search-wrap">
              <Search size={15} aria-hidden="true" className="muted-text" />
              <input
                className="logs-search-input"
                aria-label={t('logs.searchPlaceholder')}
                value={searchQuery}
                placeholder={t('logs.searchPlaceholder')}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
              {searchQuery && (
                <IconButton
                  label={t('auth.cancel')}
                  style={{ width: 20, height: 20 }}
                  onClick={() => setSearchQuery('')}
                >
                  <X size={11} />
                </IconButton>
              )}
            </div>
            <div className="logs-filter-pills">
              {(
                [
                  ['all', t('logs.filterAll')],
                  ['split', t('logs.filterSplit')],
                  ['nonEmpty', t('logs.filterNonEmpty')],
                  ['ssh', t('logs.filterSsh')],
                  ['local', t('logs.filterLocal')],
                  ['recording', t('logs.filterRecording')],
                ] as Array<[LogsFilter, string]>
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  aria-pressed={filterMode === id}
                  className={`tag-chip ${filterMode === id ? 'active' : ''}`}
                  onClick={() => setFilterMode(id)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="logs-items-scroll" ref={logsListRef} role="list">
            {visibleItems.length === 0 ? (
              <div className="logs-empty" role="listitem">
                {t('logs.noMatches')}
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => {
                    setSearchQuery('');
                    setFilterMode('all');
                  }}
                >
                  {t('logs.clearFilters')}
                </button>
              </div>
            ) : (() => {
              const allRowKeys: string[] = [];
              for (const item of visibleItems) {
                if (item.kind === 'group') {
                  allRowKeys.push(`grp-${item.group.id}`);
                  if (expandedGroups[item.group.id]) {
                    for (const pane of item.group.panes) {
                      allRowKeys.push(`sub-${pane.id}`);
                    }
                  }
                } else {
                  allRowKeys.push(`log-${item.log.id}`);
                }
              }
              const activeTabStopKey =
                (focusedRowKey && allRowKeys.includes(focusedRowKey) ? focusedRowKey : null) ??
                (activeGroup && allRowKeys.includes(`grp-${activeGroup.group.id}`)
                  ? `grp-${activeGroup.group.id}`
                  : null) ??
                (!isGroupMode && selectedId && allRowKeys.includes(`log-${selectedId}`)
                  ? `log-${selectedId}`
                  : null) ??
                allRowKeys[0] ??
                null;

              const moveLogListFocus = (
                currentEl: HTMLElement,
                mode: 'prev' | 'next' | 'first' | 'last',
              ) => {
                const container = logsListRef.current;
                if (!container) return;
                const rows = Array.from(
                  container.querySelectorAll<HTMLElement>('[data-log-row="true"]'),
                );
                if (rows.length === 0) return;
                const curIdx = rows.indexOf(currentEl);
                let nextIdx = 0;
                if (mode === 'first') nextIdx = 0;
                else if (mode === 'last') nextIdx = rows.length - 1;
                else if (mode === 'next') nextIdx = curIdx < 0 ? 0 : (curIdx + 1) % rows.length;
                else nextIdx = curIdx < 0 ? 0 : (curIdx - 1 + rows.length) % rows.length;
                const target = rows[nextIdx];
                if (target) {
                  setFocusedRowKey(target.dataset.logRowKey ?? null);
                  target.focus();
                  target.scrollIntoView({ block: 'nearest' });
                }
              };

              return visibleItems.map((item) => {
                if (item.kind === 'group') {
                  const g = item.group;
                  const dur = formatDurationBetween(g.startedAt, g.endedAt);
                  const fullTime = formatDateTime(g.startedAt);
                  const shortTime = formatSmartDateTime(g.startedAt);
                  const expanded = Boolean(expandedGroups[g.id]);
                  const isActive = activeGroup?.group.id === g.id;
                  const previewCmd = g.panes.find((p) => p.commandPreview)?.commandPreview ?? null;
                  const rowKey = `grp-${g.id}`;

                  return (
                    <div
                      key={rowKey}
                      role="listitem"
                      tabIndex={rowKey === activeTabStopKey ? 0 : -1}
                      data-log-row="true"
                      data-log-row-key={rowKey}
                      aria-current={isActive}
                      className={`logs-item ${isActive ? 'active' : ''}`}
                      onFocus={() => setFocusedRowKey(rowKey)}
                      onClick={() => void loadGroup(g)}
                      onKeyDown={(e) => {
                        if (e.target !== e.currentTarget || ignoreRowKey(e.nativeEvent)) return;
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          void loadGroup(g);
                        } else if (e.key === 'ArrowRight') {
                          e.preventDefault();
                          if (!expanded) {
                            setExpandedGroups((prev) => ({ ...prev, [g.id]: true }));
                          } else {
                            moveLogListFocus(e.currentTarget, 'next');
                          }
                        } else if (e.key === 'ArrowLeft') {
                          if (expanded) {
                            e.preventDefault();
                            setExpandedGroups((prev) => ({ ...prev, [g.id]: false }));
                          }
                        } else if (e.key === 'ArrowDown') {
                          e.preventDefault();
                          moveLogListFocus(e.currentTarget, 'next');
                        } else if (e.key === 'ArrowUp') {
                          e.preventDefault();
                          moveLogListFocus(e.currentTarget, 'prev');
                        } else if (e.key === 'Home') {
                          e.preventDefault();
                          moveLogListFocus(e.currentTarget, 'first');
                        } else if (e.key === 'End') {
                          e.preventDefault();
                          moveLogListFocus(e.currentTarget, 'last');
                        }
                      }}
                    >
                      <div className="logs-item-head">
                        <span className="logs-kind-tag is-split">
                          <Columns2 size={10} /> {t('logs.splitBadge')} ×{g.paneCount}
                        </span>
                        <strong className="logs-item-title" title={g.title}>
                          {g.title}
                        </strong>
                        <span className="logs-item-time tabular-nums" title={fullTime}>
                          {shortTime}
                        </span>
                      </div>

                      <div className="logs-item-badges">
                        <span className="pill-badge">
                          {g.encrypted ? t('logs.encrypted') : t('logs.plaintext')}
                        </span>
                        {g.status !== 'completed' && (
                          <span
                            className={`pill-badge ${g.status === 'recording' ? 'is-live' : 'is-warn'}`}
                          >
                            {statusText(g.status)}
                          </span>
                        )}
                        <span className="muted-text mono-xs tabular-nums">
                          {formatBytes(g.totalSize)} · {g.totalCommandCount} {t('logs.commandUnit')}
                          {dur ? ` · ${dur}` : ''}
                        </span>
                      </div>

                      <div className="logs-group-members">
                        {g.panes.map((p) => (
                          <span key={p.id} className="logs-member-chip" title={p.hostLabel}>
                            {p.hostLabel}
                          </span>
                        ))}
                      </div>

                      {previewCmd && (
                        <div className="logs-item-preview mono-xs" title={previewCmd}>
                          <TermIcon size={11} />
                          <span>$ {previewCmd}</span>
                        </div>
                      )}

                      <div className="logs-item-footer">
                        <button
                          type="button"
                          className="btn-ghost btn-xs"
                          aria-expanded={expanded}
                          onClick={(e) => {
                            e.stopPropagation();
                            setExpandedGroups((prev) => ({ ...prev, [g.id]: !prev[g.id] }));
                          }}
                        >
                          {expanded ? <ChevronDown size={11} /> : <ChevronRight size={11} />}
                          <span>{expanded ? t('logs.collapsePanes') : t('logs.expandPanes')}</span>
                        </button>
                        <div className="logs-item-actions">
                          <IconButton
                            label={t('logs.renameGroupTitle')}
                            title={t('logs.renameGroupTitle')}
                            onClick={(e) => {
                              e.stopPropagation();
                              setRenameModal({ kind: 'group', group: g, value: g.title });
                            }}
                          >
                            <Pencil size={12} />
                          </IconButton>
                          <IconButton
                            label={t('logs.exportHtml')}
                            title={t('logs.exportHtml')}
                            onClick={(e) => {
                              e.stopPropagation();
                              const slug =
                                g.title.replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^_|_$/g, '') ||
                                g.id;
                              setExportModal({
                                kind: 'group',
                                group: g,
                                destPath: `${dataDir}/recordings/${slug}.html`,
                              });
                            }}
                          >
                            <Download size={12} />
                          </IconButton>
                          <IconButton
                            className="icon-btn text-danger"
                            label={t('hosts.delete')}
                            title={t('hosts.delete')}
                            onClick={(e) => {
                              e.stopPropagation();
                              setDeleteTarget({ kind: 'group', group: g });
                            }}
                          >
                            <Trash2 size={12} />
                          </IconButton>
                        </div>
                      </div>

                      {expanded && (
                        <div className="logs-group-sublist" role="list" onClick={(e) => e.stopPropagation()}>
                          {g.panes.map((pane) => {
                            const subKey = `sub-${pane.id}`;
                            return (
                              <div
                                key={pane.id}
                                role="listitem"
                                tabIndex={subKey === activeTabStopKey ? 0 : -1}
                                data-log-row="true"
                                data-log-row-key={subKey}
                                aria-current={selectedId === pane.id}
                                className={`logs-group-subitem ${selectedId === pane.id ? 'active' : ''}`}
                                onFocus={() => setFocusedRowKey(subKey)}
                                onClick={() => void loadLog(pane)}
                                onKeyDown={(e) => {
                                  if (e.target !== e.currentTarget || ignoreRowKey(e.nativeEvent)) return;
                                  if (e.key === 'Enter' || e.key === ' ') {
                                    e.preventDefault();
                                    void loadLog(pane);
                                  } else if (e.key === 'ArrowLeft') {
                                    e.preventDefault();
                                    const parentEl = logsListRef.current?.querySelector<HTMLElement>(
                                      `[data-log-row-key="grp-${g.id}"]`,
                                    );
                                    if (parentEl) {
                                      setFocusedRowKey(`grp-${g.id}`);
                                      parentEl.focus();
                                      parentEl.scrollIntoView({ block: 'nearest' });
                                    }
                                  } else if (e.key === 'ArrowDown') {
                                    e.preventDefault();
                                    moveLogListFocus(e.currentTarget, 'next');
                                  } else if (e.key === 'ArrowUp') {
                                    e.preventDefault();
                                    moveLogListFocus(e.currentTarget, 'prev');
                                  } else if (e.key === 'Home') {
                                    e.preventDefault();
                                    moveLogListFocus(e.currentTarget, 'first');
                                  } else if (e.key === 'End') {
                                    e.preventDefault();
                                    moveLogListFocus(e.currentTarget, 'last');
                                  }
                                }}
                              >
                              <span className="truncate mono-xs">{pane.hostLabel}</span>
                              <span className="muted-text mono-xs tabular-nums">
                                {formatBytes(pane.size)} · {pane.commandCount} {t('logs.commandUnit')}
                              </span>
                              <IconButton
                                style={{ width: 20, height: 20 }}
                                label={t('logs.exportCast')}
                                title={t('logs.exportCast')}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setExportModal({
                                    kind: 'single',
                                    log: pane,
                                    destPath: `${dataDir}/recordings/${pane.id}.cast`,
                                  });
                                }}
                              >
                                <Download size={10} />
                              </IconButton>
                            </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                }

                const log = item.log;
                const dur = formatDurationBetween(log.startedAt, log.endedAt);
                const fullTime = formatDateTime(log.startedAt);
                const shortTime = formatSmartDateTime(log.startedAt);
                const sshKind = isSshLog(log);
                const rowKey = `log-${log.id}`;
                return (
                  <div
                    key={log.id}
                    role="listitem"
                    tabIndex={rowKey === activeTabStopKey ? 0 : -1}
                    data-log-row="true"
                    data-log-row-key={rowKey}
                    aria-current={!isGroupMode && selectedId === log.id}
                    className={`logs-item ${!isGroupMode && selectedId === log.id ? 'active' : ''}`}
                    onFocus={() => setFocusedRowKey(rowKey)}
                    onClick={() => void loadLog(log)}
                    onKeyDown={(e) => {
                      if (e.target !== e.currentTarget || ignoreRowKey(e.nativeEvent)) return;
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        void loadLog(log);
                      } else if (e.key === 'ArrowDown') {
                        e.preventDefault();
                        moveLogListFocus(e.currentTarget, 'next');
                      } else if (e.key === 'ArrowUp') {
                        e.preventDefault();
                        moveLogListFocus(e.currentTarget, 'prev');
                      } else if (e.key === 'Home') {
                        e.preventDefault();
                        moveLogListFocus(e.currentTarget, 'first');
                      } else if (e.key === 'End') {
                        e.preventDefault();
                        moveLogListFocus(e.currentTarget, 'last');
                      }
                    }}
                  >
                    <div className="logs-item-head">
                      <span className={`logs-kind-tag ${sshKind ? 'is-ssh' : 'is-local'}`}>
                        {kindLabel(log.sessionKind, log.hostLabel, t)}
                      </span>
                      <strong className="logs-item-title" title={log.hostLabel}>
                        {log.hostLabel}
                      </strong>
                      <span className="logs-item-time tabular-nums" title={fullTime}>
                        {shortTime}
                      </span>
                    </div>

                    <div className="logs-item-badges">
                      <span className="pill-badge">
                        {log.encrypted ? t('logs.encrypted') : t('logs.plaintext')}
                      </span>
                      {log.status !== 'completed' && (
                        <span
                          className={`pill-badge ${log.status === 'recording' ? 'is-live' : 'is-warn'}`}
                        >
                          {statusText(log.status)}
                        </span>
                      )}
                      <span className="muted-text mono-xs tabular-nums">
                        {formatBytes(log.size)} · {log.commandCount} {t('logs.commandUnit')}
                        {dur ? ` · ${dur}` : ''}
                      </span>
                    </div>

                    {log.lastCwd && (
                      <div className="logs-item-cwd mono-xs" title={log.lastCwd}>
                        <FolderOpen size={11} />
                        <span>{log.lastCwd}</span>
                      </div>
                    )}

                    <div className="logs-item-footer">
                      <div className="logs-item-preview mono-xs" title={log.commandPreview ?? ''}>
                        <TermIcon size={11} />
                        <span>{log.commandPreview || t('logs.noCommandsHint')}</span>
                      </div>
                      <div className="logs-item-actions">
                        <IconButton
                          label={t('logs.renameTitle')}
                          title={t('logs.renameTitle')}
                          onClick={(e) => {
                            e.stopPropagation();
                            setRenameModal({ kind: 'single', log, value: log.hostLabel });
                          }}
                        >
                          <Pencil size={12} />
                        </IconButton>
                        <IconButton
                          label={t('logs.exportCast')}
                          title={t('logs.exportCast')}
                          onClick={(e) => {
                            e.stopPropagation();
                            setExportModal({
                              kind: 'single',
                              log,
                              destPath: `${dataDir}/recordings/${log.id}.cast`,
                            });
                          }}
                        >
                          <Download size={12} />
                        </IconButton>
                        <IconButton
                          className="icon-btn text-danger"
                          label={t('hosts.delete')}
                          title={t('hosts.delete')}
                          onClick={(e) => {
                            e.stopPropagation();
                            setDeleteTarget({ kind: 'single', log });
                          }}
                        >
                          <Trash2 size={12} />
                        </IconButton>
                      </div>
                    </div>
                  </div>
                );
              });
            })()}
          </div>
        </section>

        {/* Right: Single-Pane OR Synchronized Multi-Pane Split Playback Theater */}
        <section className={`logs-player-pane${showPlayer ? '' : ' is-idle'}`}>
          {!showPlayer && (
            <div className="logs-empty">
              <CirclePlay size={32} strokeWidth={1.5} />
              <strong>{t(hasRecordings ? 'logs.selectRecording' : 'logs.emptyTitle')}</strong>
              {!hasRecordings && <span>{t('logs.recordHint')}</span>}
            </div>
          )}
          <div className="logs-controls">
            <button
              type="button"
              className="btn-primary btn-xs"
              disabled={!canPlay}
              onClick={() => {
                if (isGroupMode && activeGroup) {
                  if (groupMasterMsRef.current >= activeGroup.totalDurationMs) {
                    handleScrubGroup(0);
                  }
                  setPlaying((p) => !p);
                } else {
                  if (cursorIdx >= events.length) handleScrubSingle(0);
                  setPlaying((p) => !p);
                }
              }}
            >
              {playing ? <Pause size={12} /> : <Play size={12} />}
              <span>{playing ? t('logs.pause') : t('logs.play')}</span>
            </button>
            <button
              type="button"
              className="btn-ghost btn-xs"
              disabled={!canPlay}
              onClick={() => {
                if (isGroupMode) {
                  handleScrubGroup(0);
                  setPlaying(true);
                } else {
                  handleScrubSingle(0);
                  setPlaying(true);
                }
              }}
            >
              <RotateCcw size={12} />
              <span>{t('logs.replay')}</span>
            </button>
            <select
              className="ui-select"
              aria-label={t('logs.speed')}
              value={speed}
              onChange={(e) => setSpeed(Number(e.target.value))}
            >
              <option value={0.5}>0.5x</option>
              <option value={1}>1x</option>
              <option value={2}>2x</option>
              <option value={4}>4x</option>
            </select>

            {isGroupMode && activeGroup ? (
              <>
                <input
                  type="range"
                  aria-label={t('logs.position')}
                  aria-valuetext={`${formatElapsedMs(groupMasterMs)} / ${formatElapsedMs(activeGroup.totalDurationMs)}`}
                  min={0}
                  max={activeGroup.totalDurationMs}
                  value={groupMasterMs}
                  style={{ flex: 1 }}
                  onChange={(e) => handleScrubGroup(Number(e.target.value))}
                />
                <span className="muted-text mono tabular-nums">
                  {formatElapsedMs(groupMasterMs)} / {formatElapsedMs(activeGroup.totalDurationMs)}
                </span>
                {activeGroup.incomplete && (
                  <span className="banner-danger-inline">{t('logs.incomplete')}</span>
                )}
              </>
            ) : (
              <>
                <input
                  type="range"
                  aria-label={t('logs.position')}
                  aria-valuetext={`${cursorIdx} / ${events.length}`}
                  min={0}
                  max={events.length}
                  value={cursorIdx}
                  style={{ flex: 1 }}
                  onChange={(e) => handleScrubSingle(Number(e.target.value))}
                />
                <span className="muted-text mono tabular-nums">
                  {cursorIdx}/{events.length}
                  {hasMoreFrames !== null ? '+' : ''}
                </span>
                {incomplete && <span className="banner-danger-inline">{t('logs.incomplete')}</span>}
              </>
            )}
          </div>

          <div className="logs-stage-split">
            {isGroupMode && activeGroup ? (
              <div className="logs-split-stage">
                <SplitPlaybackTree
                  key={activeGroup.group.id}
                  node={activeGroup.layout}
                  trackById={activeGroup.trackById}
                  theme={theme}
                  t={t}
                  onRegister={handleRegisterGroupPane}
                />
              </div>
            ) : (
              <div className="logs-xterm-host" ref={termHostRef} />
            )}

            <div className="logs-markers-pane">
              <strong title={t('logs.markers')}>{t('logs.markerTitle')}</strong>
              <div className="logs-search-wrap">
                <Search size={14} aria-hidden="true" className="muted-text" />
                <input
                  className="logs-search-input"
                  aria-label={t('logs.filterMarkers')}
                  placeholder={t('logs.filterMarkers')}
                  value={markerFilter}
                  onChange={(e) => setMarkerFilter(e.target.value)}
                />
              </div>
              <div className="logs-markers-list">
                {markerCount === 0 && (
                  <div className="muted-text">
                    {t(markerFilter.trim() ? 'logs.noMarkerMatches' : 'logs.noMarkers')}
                  </div>
                )}
                {isGroupMode && activeGroup
                  ? filteredGroupMarkers.map((entry, idx) => (
                      <button
                        key={`${entry.hostLabel}-${entry.frameSeq}-${idx}`}
                        type="button"
                        className="marker-btn"
                        onClick={() => handleScrubGroup(entry.elapsedMs)}
                      >
                        <span className="logs-marker-host" title={entry.hostLabel}>
                          {entry.hostLabel}
                        </span>
                        <span className="truncate mono" style={{ flex: 1 }}>
                          {entry.command ??
                            (entry.cols
                              ? `${entry.cols}x${entry.rows}`
                              : `${t('logs.frame')} #${entry.frameSeq}`)}
                        </span>
                        <span className="muted-text tabular-nums">
                          {formatElapsedMs(entry.elapsedMs)}
                        </span>
                      </button>
                    ))
                  : filteredSingleEntries.map((entry, idx) => (
                      <button
                        key={`${entry.frameSeq}-${idx}`}
                        type="button"
                        className="marker-btn"
                        onClick={() => void handleSeekIndexEntry(entry)}
                      >
                        {entry.command
                          ? <TermIcon size={13} aria-label={t('pane.timeline')} />
                          : <span className="pill-badge">{entry.kind}</span>}
                        <span className="truncate mono" style={{ flex: 1 }}>
                          {entry.command ??
                            (entry.cols
                              ? `${entry.cols}x${entry.rows}`
                              : `${t('logs.frame')} #${entry.frameSeq}`)}
                        </span>
                        <span className="muted-text tabular-nums">
                          {formatElapsedMs(entry.elapsedMs)}
                        </span>
                      </button>
                    ))}
              </div>
            </div>
          </div>
        </section>
      </div>

      {renameModal && (
        <Dialog
          open
          onClose={() => setRenameModal(null)}
          ariaLabelledBy="logs-rename-modal-title"
          cardClassName="modal-card modal-sm"
        >
            <form onSubmit={(e) => void handleRename(e)}>
              <div className="modal-header">
                <h3 id="logs-rename-modal-title">
                  {renameModal.kind === 'group' ? t('logs.renameGroupTitle') : t('logs.renameTitle')}
                </h3>
                <IconButton label={t('auth.cancel')} onClick={() => setRenameModal(null)}>
                  <X size={14} />
                </IconButton>
              </div>
              <div className="modal-body form-grid">
                <label className="form-row">
                  <span>{t('hosts.label')}</span>
                  <input
                    required
                    autoFocus
                    value={renameModal.value}
                    onChange={(e) => setRenameModal({ ...renameModal, value: e.target.value })}
                  />
                </label>
              </div>
              <div className="modal-footer">
                <button type="button" className="btn-ghost" onClick={() => setRenameModal(null)}>
                  {t('auth.cancel')}
                </button>
                <button type="submit" className="btn-primary">
                  {t('settings.save')}
                </button>
              </div>
            </form>
        </Dialog>
      )}

      {exportModal && (
        <Dialog
          open
          onClose={() => setExportModal(null)}
          ariaLabelledBy="logs-export-modal-title"
          cardClassName="modal-card"
        >
            <form onSubmit={(e) => void handleExport(e)}>
              <div className="modal-header">
                <h3 id="logs-export-modal-title">
                  {exportModal.kind === 'group' ? t('logs.exportHtml') : t('logs.exportCast')}
                </h3>
                <IconButton label={t('auth.cancel')} onClick={() => setExportModal(null)}>
                  <X size={14} />
                </IconButton>
              </div>
              <div className="modal-body form-grid">
                <label className="form-row">
                  <span>
                    {exportModal.kind === 'group'
                      ? t('logs.exportHtmlDest')
                      : t('logs.exportDest')}
                  </span>
                  <input
                    required
                    autoFocus
                    value={exportModal.destPath}
                    onChange={(e) =>
                      setExportModal({ ...exportModal, destPath: e.target.value })
                    }
                  />
                </label>
              </div>
              <div className="modal-footer">
                <button type="button" className="btn-ghost" onClick={() => setExportModal(null)}>
                  {t('auth.cancel')}
                </button>
                <button type="submit" className="btn-primary">
                  {exportModal.kind === 'group' ? t('logs.exportHtml') : t('logs.exportCast')}
                </button>
              </div>
            </form>
        </Dialog>
      )}

      {deleteTarget && (
        <Dialog
          open
          role="alertdialog"
          onClose={() => setDeleteTarget(null)}
          ariaLabelledBy="logs-delete-modal-title"
          cardClassName="modal-card modal-sm"
        >
            <div className="modal-header">
              <h3 id="logs-delete-modal-title">{t('hosts.delete')}</h3>
            </div>
            <div className="modal-body">
              {deleteTarget.kind === 'group' ? (
                <>
                  <p className="muted-text" style={{ margin: '0 0 6px', fontSize: 12 }}>
                    {t('logs.deleteGroupConfirm')}
                  </p>
                  <p className="mono-xs" style={{ margin: 0 }}>
                    {deleteTarget.group.title} ({deleteTarget.group.paneCount}{' '}
                    {t('logs.splitPanesUnit')}) · {formatDateTime(deleteTarget.group.startedAt)}
                  </p>
                </>
              ) : (
                <p className="mono-xs" style={{ margin: 0 }}>
                  {deleteTarget.log.hostLabel} · {formatDateTime(deleteTarget.log.startedAt)}
                </p>
              )}
            </div>
            <div className="modal-footer">
              <button type="button" className="btn-ghost" onClick={() => setDeleteTarget(null)}>
                {t('auth.cancel')}
              </button>
              <button type="button" className="btn-danger" onClick={() => void handleDelete()}>
                {t('hosts.delete')}
              </button>
            </div>
        </Dialog>
      )}

      {cleanEmptyOpen && (
        <Dialog
          open
          role="alertdialog"
          onClose={() => setCleanEmptyOpen(false)}
          ariaLabelledBy="logs-clean-empty-modal-title"
          cardClassName="modal-card modal-sm"
        >
            <div className="modal-header">
              <h3 id="logs-clean-empty-modal-title">{t('logs.cleanEmpty')}</h3>
            </div>
            <div className="modal-body">
              <p className="muted-text" style={{ margin: 0, fontSize: 12.5 }}>
                {t('logs.cleanEmptyConfirm')} ({emptyCleanableCount})
              </p>
            </div>
            <div className="modal-footer">
              <button type="button" className="btn-ghost" onClick={() => setCleanEmptyOpen(false)}>
                {t('auth.cancel')}
              </button>
              <button type="button" className="btn-danger" onClick={() => void handleCleanEmpty()}>
                {t('logs.cleanEmpty')}
              </button>
            </div>
        </Dialog>
      )}
    </div>
  );
};
