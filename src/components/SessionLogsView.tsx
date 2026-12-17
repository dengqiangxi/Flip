import React, { useCallback, useEffect, useRef, useState } from 'react';
import { X } from 'lucide-react';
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
  deleteSessionLog,
  exportSessionLogAsciicast,
  listSessionLogs,
  readSessionLogEvents,
  readSessionLogIndex,
} from '../lib/ipc';
import { buildXtermTheme } from '../lib/theme';

interface SessionLogsViewProps {
  dataDir: string;
  theme: ThemeDefinition;
  t: (key: I18nKey) => string;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

export const SessionLogsView: React.FC<SessionLogsViewProps> = ({ dataDir, theme, t }) => {
  const [logs, setLogs] = useState<SessionLogRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string>('');
  const [indexData, setIndexData] = useState<RecordingIndexResult | null>(null);
  const [events, setEvents] = useState<RecordingEvent[]>([]);
  const [incomplete, setIncomplete] = useState(false);

  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<number>(1);
  const [cursorIdx, setCursorIdx] = useState<number>(0);
  const [markerFilter, setMarkerFilter] = useState('');

  const [exportModal, setExportModal] = useState<{ log: SessionLogRecord; destPath: string } | null>(
    null,
  );
  const [deleteTarget, setDeleteTarget] = useState<SessionLogRecord | null>(null);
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

  // Mount dedicated read-only playback xterm ONCE (never reset playback on theme change!)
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
      // Load initial bounded chunk (up to 32 frames ~= 2 MiB) so large recordings open instantly;
      // use index markers for O(1) random seek into later parts!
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

  // Playback step loop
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

  // O(1) random seek via encrypted/plaintext sidecar index offset!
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
        // Render first few events immediately for crisp seek visual
        const preview = Math.min(slice.events.length, 20);
        for (let i = 0; i < preview; i += 1) {
          applyEventToTerm(slice.events[i]);
        }
        setCursorIdx(preview);
      }
      setInfoMsg(`Seeked to frame #${entry.frameSeq} (offset ${entry.fileOffset} B)`);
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

  const filteredEntries = (indexData?.entries ?? []).filter((entry) => {
    if (!markerFilter.trim()) return true;
    const q = markerFilter.trim().toLowerCase();
    return (
      (entry.command ?? '').toLowerCase().includes(q) ||
      (entry.cwd ?? '').toLowerCase().includes(q) ||
      entry.kind.toLowerCase().includes(q)
    );
  });

  return (
    <div className="entity-view">
      <div className="entity-header">
        <h2>{t('logs.title')}</h2>
        <button className="btn-ghost btn-xs" onClick={() => void refresh()}>
          {t('sftp.refresh')}
        </button>
      </div>

      {errorMsg && <div className="banner-error">{errorMsg}</div>}
      {infoMsg && <div className="banner-info">{infoMsg}</div>}

      <div className="logs-layout">
        {/* Left: Recorded Sessions List */}
        <section className="logs-list-pane">
          {logs.length === 0 ? (
            <div className="empty-state">{t('logs.empty')}</div>
          ) : (
            logs.map((log) => (
              <div
                key={log.id}
                className={`logs-item ${selectedId === log.id ? 'active' : ''}`}
                onClick={() => void loadLog(log)}
              >
                <div className="entity-card-title">
                  <strong>{log.hostLabel}</strong>
                  <span className="pill-badge">
                    {log.encrypted ? t('logs.encrypted') : t('logs.plaintext')}
                  </span>
                  {log.status !== 'completed' && (
                    <span className="pill-badge">{log.status}</span>
                  )}
                </div>
                <div className="muted-text mono">
                  {formatBytes(log.size)} · {log.commandCount} cmds · {log.startedAt.slice(0, 19)}
                </div>
                <div className="sftp-row-actions" style={{ marginTop: 6 }}>
                  <button
                    className="btn-secondary btn-xs"
                    onClick={(e) => {
                      e.stopPropagation();
                      setExportModal({
                        log,
                        destPath: `${dataDir}/recordings/${log.id}.cast`,
                      });
                    }}
                  >
                    {t('logs.exportCast')}
                  </button>
                  <button
                    className="btn-danger-ghost btn-xs"
                    onClick={(e) => {
                      e.stopPropagation();
                      setDeleteTarget(log);
                    }}
                  >
                    {t('hosts.delete')}
                  </button>
                </div>
              </div>
            ))
          )}
        </section>

        {/* Right: Playback Theater + Sidecar Random Seek Index */}
        <section className="logs-player-pane">
          <div className="logs-controls">
            <button
              className="btn-primary btn-xs"
              disabled={events.length === 0}
              onClick={() => {
                if (cursorIdx >= events.length) handleScrubTo(0);
                setPlaying((p) => !p);
              }}
            >
              {playing ? t('logs.pause') : t('logs.play')}
            </button>
            <button
              className="btn-ghost btn-xs"
              disabled={events.length === 0}
              onClick={() => {
                handleScrubTo(0);
                setPlaying(true);
              }}
            >
              {t('logs.replay')}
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
            <span className="muted-text mono">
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
                    className="marker-btn"
                    onClick={() => void handleSeekIndexEntry(entry)}
                  >
                    <span className="pill-badge">{entry.kind}</span>
                    <span className="truncate mono">
                      {entry.command ??
                        (entry.cols ? `${entry.cols}x${entry.rows}` : `frame #${entry.frameSeq}`)}
                    </span>
                    <span className="muted-text">{entry.elapsedMs}ms</span>
                  </button>
                ))}
              </div>
            </div>
          </div>
        </section>
      </div>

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
              <p className="mono">
                {deleteTarget.hostLabel} ({deleteTarget.fileName})
              </p>
            </div>
            <div className="modal-footer">
              <button className="btn-ghost" onClick={() => setDeleteTarget(null)}>
                {t('auth.cancel')}
              </button>
              <button className="btn-danger" onClick={() => void handleDelete()}>
                {t('hosts.delete')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
