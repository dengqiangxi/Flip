import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Clock,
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
import '@xterm/xterm/css/xterm.css';
import type {
  FlipErrorPayload,
  RecordingEvent,
  RecordingIndexEntry,
  RecordingIndexResult,
  SessionLogRecord,
  ThemeDefinition,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  deleteEmptySessionLogs,
  deleteSessionLog,
  exportSessionLogAsciicast,
  listSessionLogs,
  readSessionLogEvents,
  readSessionLogIndex,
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

type LogsFilter = 'all' | 'nonEmpty' | 'ssh' | 'local' | 'recording';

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

export const SessionLogsView: React.FC<SessionLogsViewProps> = ({ dataDir, theme, t }) => {
  const [logs, setLogs] = useState<SessionLogRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string>('');
  const [indexData, setIndexData] = useState<RecordingIndexResult | null>(null);
  const [events, setEvents] = useState<RecordingEvent[]>([]);
  const [incomplete, setIncomplete] = useState(false);

  const [searchQuery, setSearchQuery] = useState('');
  const [filterMode, setFilterMode] = useState<LogsFilter>('all');

  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<number>(1);
  const [cursorIdx, setCursorIdx] = useState<number>(0);
  const [markerFilter, setMarkerFilter] = useState('');

  const [exportModal, setExportModal] = useState<{ log: SessionLogRecord; destPath: string } | null>(
    null,
  );
  const [renameModal, setRenameModal] = useState<{ log: SessionLogRecord; value: string } | null>(
    null,
  );
  const [deleteTarget, setDeleteTarget] = useState<SessionLogRecord | null>(null);
  const [cleanEmptyOpen, setCleanEmptyOpen] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);

  const termHostRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const playTimerRef = useRef<number | null>(null);
  const loadGenRef = useRef<number>(0);
  const [hasMoreFrames, setHasMoreFrames] = useState<number | null>(null);

  const refresh = useCallback(async () => {
    try {
      const list = await listSessionLogs();
      setLogs(list);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    const host = termHostRef.current;
    if (!host) return;
    const term = new Terminal({
      disableStdin: true,
      cursorBlink: false,
      fontFamily: 'SF Mono, Menlo, Monaco, monospace',
      fontSize: 12,
      scrollback: 10000,
      theme: buildXtermTheme(theme),
    });
    term.open(host);
    termRef.current = term;
    return () => {
      if (playTimerRef.current !== null) window.clearTimeout(playTimerRef.current);
      term.dispose();
      termRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (termRef.current) {
      termRef.current.options.theme = buildXtermTheme(theme);
    }
  }, [theme]);

  const stopPlaybackTimer = () => {
    if (playTimerRef.current !== null) {
      window.clearTimeout(playTimerRef.current);
      playTimerRef.current = null;
    }
  };

  const loadLog = async (log: SessionLogRecord) => {
    const gen = ++loadGenRef.current;
    stopPlaybackTimer();
    setPlaying(false);
    setErrorMsg(null);
    setInfoMsg(null);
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

  const applyEventToTerm = (ev: RecordingEvent) => {
    const term = termRef.current;
    if (!term) return;
    if (ev.kind === 'o') {
      term.write(ev.data);
    } else if (ev.kind === 'r') {
      const [c, r] = ev.data.split('x').map(Number);
      if (c > 1 && r > 0) term.resize(c, r);
    }
  };

  useEffect(() => {
    stopPlaybackTimer();
    if (!playing || cursorIdx >= events.length) {
      if (playing && cursorIdx >= events.length) setPlaying(false);
      return;
    }
    const ev = events[cursorIdx];
    const delayMs = Math.min(800, Math.max(4, Math.round((ev.deltaSecs * 1000) / speed)));
    playTimerRef.current = window.setTimeout(() => {
      applyEventToTerm(ev);
      setCursorIdx((i) => i + 1);
    }, delayMs);
    return stopPlaybackTimer;
  }, [playing, cursorIdx, events, speed]);

  const handleScrubTo = (targetIdx: number) => {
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
      applyEventToTerm(events[i]);
    }
    setCursorIdx(clamped);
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
          applyEventToTerm(slice.events[i]);
        }
        setCursorIdx(preview);
      }
      setInfoMsg(`Seeked to frame #${entry.frameSeq} (${formatElapsedMs(entry.elapsedMs)})`);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleExport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!exportModal) return;
    setErrorMsg(null);
    try {
      const bytes = await exportSessionLogAsciicast(exportModal.log.id, exportModal.destPath);
      setInfoMsg(`Exported asciicast v3 (${formatBytes(bytes)}) → ${exportModal.destPath}`);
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
      const updated = await renameSessionLog(renameModal.log.id, renameModal.value.trim());
      setLogs((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
      setRenameModal(null);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    const id = deleteTarget.id;
    setDeleteTarget(null);
    try {
      await deleteSessionLog(id);
      if (selectedId === id) {
        setSelectedId('');
        setIndexData(null);
        setEvents([]);
        termRef.current?.reset();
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
      if (selectedId && logs.some((l) => l.id === selectedId && l.commandCount === 0 && l.status !== 'recording')) {
        setSelectedId('');
        setIndexData(null);
        setEvents([]);
        termRef.current?.reset();
      }
      await refresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const emptyCleanableCount = useMemo(
    () => logs.filter((l) => l.status !== 'recording' && l.commandCount === 0).length,
    [logs],
  );

  const visibleLogs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return logs.filter((log) => {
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
    });
  }, [logs, searchQuery, filterMode]);

  const filteredEntries = (indexData?.entries ?? []).filter((entry) => {
    if (!markerFilter.trim()) return true;
    const q = markerFilter.trim().toLowerCase();
    return (
      (entry.command ?? '').toLowerCase().includes(q) ||
      (entry.cwd ?? '').toLowerCase().includes(q) ||
      entry.kind.toLowerCase().includes(q)
    );
  });

  const statusText = (st: string) => {
    if (st === 'recording') return t('logs.statusRecording');
    if (st === 'incomplete') return t('logs.statusIncomplete');
    return t('logs.statusCompleted');
  };

  return (
    <div className="entity-view">
      <div className="entity-header">
        <h2>{t('logs.title')}</h2>
        <div className="row-actions">
          {emptyCleanableCount > 0 && (
            <button
              type="button"
              className="btn-ghost btn-xs"
              onClick={() => setCleanEmptyOpen(true)}
            >
              <Trash2 size={12} /> {t('logs.cleanEmpty')} ({emptyCleanableCount})
            </button>
          )}
          <button type="button" className="btn-ghost btn-xs" onClick={() => void refresh()}>
            <RefreshCw size={12} /> {t('sftp.refresh')}
          </button>
        </div>
      </div>

      {errorMsg && <div className="banner-error">{errorMsg}</div>}
      {infoMsg && <div className="banner-info">{infoMsg}</div>}

      <div className="logs-layout">
        {/* Left: Searchable & Distinguishable Recorded Sessions List */}
        <section className="logs-list-pane">
          <div className="logs-list-toolbar">
            <div className="logs-search-wrap">
              <Search size={12} className="muted-text" />
              <input
                className="logs-search-input"
                value={searchQuery}
                placeholder={t('logs.searchPlaceholder')}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
              {searchQuery && (
                <button
                  type="button"
                  className="icon-btn"
                  style={{ width: 20, height: 20 }}
                  onClick={() => setSearchQuery('')}
                >
                  <X size={11} />
                </button>
              )}
            </div>
            <div className="logs-filter-pills">
              {(
                [
                  ['all', t('logs.filterAll')],
                  ['nonEmpty', t('logs.filterNonEmpty')],
                  ['ssh', t('logs.filterSsh')],
                  ['local', t('logs.filterLocal')],
                  ['recording', t('logs.filterRecording')],
                ] as Array<[LogsFilter, string]>
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  className={`tag-chip ${filterMode === id ? 'active' : ''}`}
                  onClick={() => setFilterMode(id)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="logs-items-scroll">
            {visibleLogs.length === 0 ? (
              <div className="empty-state">{t('logs.empty')}</div>
            ) : (
              visibleLogs.map((log) => {
                const dur = formatDurationBetween(log.startedAt, log.endedAt);
                const fullTime = formatDateTime(log.startedAt);
                const shortTime = formatSmartDateTime(log.startedAt);
                const sshKind = isSshLog(log);
                return (
                  <div
                    key={log.id}
                    className={`logs-item ${selectedId === log.id ? 'active' : ''}`}
                    onClick={() => void loadLog(log)}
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
                        {formatBytes(log.size)} · {log.commandCount} cmds
                        {dur ? ` · ${dur}` : ''}
                      </span>
                    </div>

                    {log.lastCwd && (
                      <div className="logs-item-cwd mono-xs" title={log.lastCwd}>
                        <FolderOpen size={11} />
                        <span>{log.lastCwd}</span>
                      </div>
                    )}

                    <div className="logs-item-preview mono-xs" title={log.commandPreview ?? ''}>
                      <TermIcon size={11} />
                      <span>
                        {log.commandPreview
                          ? `$ ${log.commandPreview}`
                          : t('logs.noCommandsHint')}
                      </span>
                    </div>

                    <div className="logs-item-footer">
                      <span className="muted-text mono-xs tabular-nums" title={fullTime}>
                        <Clock size={10} style={{ verticalAlign: -1, marginRight: 3 }} />
                        {fullTime}
                      </span>
                      <div className="logs-item-actions">
                        <button
                          type="button"
                          className="icon-btn"
                          title={t('logs.renameTitle')}
                          onClick={(e) => {
                            e.stopPropagation();
                            setRenameModal({ log, value: log.hostLabel });
                          }}
                        >
                          <Pencil size={12} />
                        </button>
                        <button
                          type="button"
                          className="icon-btn"
                          title={t('logs.exportCast')}
                          onClick={(e) => {
                            e.stopPropagation();
                            setExportModal({
                              log,
                              destPath: `${dataDir}/recordings/${log.id}.cast`,
                            });
                          }}
                        >
                          <Download size={12} />
                        </button>
                        <button
                          type="button"
                          className="icon-btn text-danger"
                          title={t('hosts.delete')}
                          onClick={(e) => {
                            e.stopPropagation();
                            setDeleteTarget(log);
                          }}
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </section>

        {/* Right: Playback Theater + Sidecar Random Seek Index */}
        <section className="logs-player-pane">
          <div className="logs-controls">
            <button
              type="button"
              className="btn-primary btn-xs"
              disabled={events.length === 0}
              onClick={() => {
                if (cursorIdx >= events.length) handleScrubTo(0);
                setPlaying((p) => !p);
              }}
            >
              {playing ? <Pause size={12} /> : <Play size={12} />}
              <span>{playing ? t('logs.pause') : t('logs.play')}</span>
            </button>
            <button
              type="button"
              className="btn-ghost btn-xs"
              disabled={events.length === 0}
              onClick={() => {
                handleScrubTo(0);
                setPlaying(true);
              }}
            >
              <RotateCcw size={12} />
              <span>{t('logs.replay')}</span>
            </button>
            <select
              className="inline-select"
              value={speed}
              onChange={(e) => setSpeed(Number(e.target.value))}
            >
              <option value={0.5}>0.5x</option>
              <option value={1}>1x</option>
              <option value={2}>2x</option>
              <option value={4}>4x</option>
            </select>
            <input
              type="range"
              min={0}
              max={events.length}
              value={cursorIdx}
              style={{ flex: 1 }}
              onChange={(e) => handleScrubTo(Number(e.target.value))}
            />
            <span className="muted-text mono tabular-nums">
              {cursorIdx}/{events.length}
              {hasMoreFrames !== null ? '+' : ''}
            </span>
            {incomplete && <span className="banner-danger-inline">{t('logs.incomplete')}</span>}
          </div>

          <div className="logs-stage-split">
            <div className="logs-xterm-host" ref={termHostRef} />
            <div className="logs-markers-pane">
              <div className="sftp-bottom-title">{t('logs.markers')}</div>
              <input
                className="sftp-path-input"
                placeholder={t('logs.filterMarkers')}
                value={markerFilter}
                onChange={(e) => setMarkerFilter(e.target.value)}
              />
              <div className="logs-markers-list">
                {filteredEntries.map((entry, idx) => (
                  <button
                    key={`${entry.frameSeq}-${idx}`}
                    type="button"
                    className="marker-btn"
                    onClick={() => void handleSeekIndexEntry(entry)}
                  >
                    <span className="pill-badge">{entry.kind}</span>
                    <span className="truncate mono">
                      {entry.command ??
                        (entry.cols ? `${entry.cols}x${entry.rows}` : `frame #${entry.frameSeq}`)}
                    </span>
                    <span className="muted-text tabular-nums">{formatElapsedMs(entry.elapsedMs)}</span>
                  </button>
                ))}
              </div>
            </div>
          </div>
        </section>
      </div>

      {renameModal && (
        <div className="modal-backdrop" onMouseDown={() => setRenameModal(null)}>
          <div className="modal-card modal-sm" onMouseDown={(e) => e.stopPropagation()}>
            <form onSubmit={(e) => void handleRename(e)}>
              <div className="modal-header">
                <h3>{t('logs.renameTitle')}</h3>
                <button type="button" className="icon-btn" onClick={() => setRenameModal(null)}>
                  <X size={14} />
                </button>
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
          </div>
        </div>
      )}

      {exportModal && (
        <div className="modal-backdrop" onMouseDown={() => setExportModal(null)}>
          <div className="modal-card" onMouseDown={(e) => e.stopPropagation()}>
            <form onSubmit={(e) => void handleExport(e)}>
              <div className="modal-header">
                <h3>{t('logs.exportCast')}</h3>
                <button type="button" className="icon-btn" onClick={() => setExportModal(null)}>
                  <X size={14} />
                </button>
              </div>
              <div className="modal-body form-grid">
                <label className="form-row">
                  <span>{t('logs.exportDest')}</span>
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
                  {t('logs.exportCast')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {deleteTarget && (
        <div className="modal-backdrop" onMouseDown={() => setDeleteTarget(null)}>
          <div className="modal-card modal-sm" onMouseDown={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>{t('hosts.delete')}</h3>
            </div>
            <div className="modal-body">
              <p className="mono-xs">
                {deleteTarget.hostLabel} · {formatDateTime(deleteTarget.startedAt)}
              </p>
            </div>
            <div className="modal-footer">
              <button type="button" className="btn-ghost" onClick={() => setDeleteTarget(null)}>
                {t('auth.cancel')}
              </button>
              <button type="button" className="btn-danger" onClick={() => void handleDelete()}>
                {t('hosts.delete')}
              </button>
            </div>
          </div>
        </div>
      )}

      {cleanEmptyOpen && (
        <div className="modal-backdrop" onMouseDown={() => setCleanEmptyOpen(false)}>
          <div className="modal-card modal-sm" onMouseDown={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>{t('logs.cleanEmpty')}</h3>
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
          </div>
        </div>
      )}
    </div>
  );
};
