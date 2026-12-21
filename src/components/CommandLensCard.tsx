import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Copy,
  Download,
  FileCode2,
  Search,
  Sparkles,
  Table2,
  X,
} from 'lucide-react';
import type { CommandBlockDetail } from '../types';
import type { I18nKey } from '../lib/i18n';
import { filterAndSortStructuredRows } from '../lib/clusterHelpers';
import { buildSinglePaneLensCsvFallback, getLensDisplayTitle } from '../lib/commandBlocks';
import { clipboardWriteText, exportCommandBlockCsv, exportTextFile } from '../lib/ipc';

interface CommandLensCardProps {
  sessionId: string;
  detail: CommandBlockDetail | null;
  loading: boolean;
  fallbackRawText?: string | null;
  t: (key: I18nKey) => string;
  onNotify?: (msg: string, tone?: 'info' | 'ok' | 'warn' | 'danger') => void;
  onFaultHandoff?: (blockId: string) => void;
  onCopyFaultContext?: (blockId: string) => void;
  onClose: () => void;
}

export const CommandLensCard: React.FC<CommandLensCardProps> = ({
  sessionId,
  detail,
  loading,
  fallbackRawText,
  t,
  onNotify,
  onFaultHandoff,
  onCopyFaultContext,
  onClose,
}) => {
  const hasStructured = Boolean(detail?.structured);
  const [viewMode, setViewMode] = useState<'table' | 'raw'>(hasStructured ? 'table' : 'raw');
  const [search, setSearch] = useState('');
  const [anomaliesOnly, setAnomaliesOnly] = useState(false);
  const [sortColIdx, setSortColIdx] = useState<number | null>(null);
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');

  useEffect(() => {
    setViewMode(detail?.structured ? 'table' : 'raw');
    setSearch('');
    setAnomaliesOnly(false);
    setSortColIdx(null);
    setSortDir('asc');
  }, [detail?.block.id, detail?.structured]);

  const table = detail?.structured ?? null;

  const filteredRows = useMemo(() => {
    if (!table) return [];
    const numeric = sortColIdx !== null ? Boolean(table.columns[sortColIdx]?.numeric) : false;
    return filterAndSortStructuredRows(
      table.rows,
      search,
      anomaliesOnly,
      sortColIdx,
      sortDir,
      numeric,
    );
  }, [table, search, anomaliesOnly, sortColIdx, sortDir]);

  const rawText = useMemo(() => {
    if (detail?.capturedOutput !== undefined && detail?.capturedOutput !== null) {
      return detail.capturedOutput;
    }
    return fallbackRawText ?? '';
  }, [detail?.capturedOutput, fallbackRawText]);

  const handleSort = (idx: number) => {
    if (sortColIdx === idx) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortColIdx(idx);
      setSortDir('asc');
    }
  };

  const handleCopyCsv = async () => {
    if (!detail || !table) return;
    try {
      const csv = await exportCommandBlockCsv(sessionId, detail.block.id);
      await clipboardWriteText(csv);
      onNotify?.(t('block.lensCsvCopied'), 'ok');
    } catch {
      const csv = buildSinglePaneLensCsvFallback(table);
      await clipboardWriteText(csv);
      onNotify?.(t('block.lensCsvCopied'), 'ok');
    }
  };

  const handleCopyRaw = async () => {
    if (!detail) return;
    await clipboardWriteText(rawText || detail.block.command);
    onNotify?.(t('block.copyOutput'), 'ok');
  };

  const handleExportTxt = () => {
    if (!detail) return;
    const dest = `~/Downloads/flip-block-${detail.block.id.slice(0, 8)}.txt`;
    void exportTextFile(dest, `# ${detail.block.command}\n\n${rawText || detail.block.command}\n`)
      .then((n) => onNotify?.(`Saved ${dest} (${n} B)`, 'ok'))
      .catch((e) => onNotify?.(String(e), 'danger'));
  };

  const blk = detail?.block;
  const lensTitle = table
    ? table.title
    : blk?.lensKind
      ? getLensDisplayTitle(blk.lensKind)
      : t('block.lensCardTitle');

  return (
    <div className="pane-blocks-drawer pane-lens-drawer" onMouseDown={(e) => e.stopPropagation()}>
      <div
        className="conn-log-header"
        style={{ flexDirection: 'column', alignItems: 'stretch', gap: 6 }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
          <Table2 size={14} style={{ color: 'var(--ui-accent)', flexShrink: 0 }} />
          <strong style={{ whiteSpace: 'nowrap', flexShrink: 0 }}>{lensTitle}</strong>
          {blk && (
            <>
              <span
                className={`exit-pill ${blk.exitCode === null ? 'exit-running' : blk.exitCode === 0 ? 'exit-ok' : 'exit-err'}`}
                style={{ flexShrink: 0 }}
              >
                {blk.exitCode === null ? '…' : blk.exitCode}
              </span>
              <code
                className="mono-xs truncate"
                style={{ flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis' }}
                title={blk.command}
              >
                {blk.command}
              </code>
              <span
                className="muted-text tabular-nums"
                style={{ fontSize: 11, whiteSpace: 'nowrap', flexShrink: 0 }}
              >
                {blk.durationMs >= 1000
                  ? `${(blk.durationMs / 1000).toFixed(1)}s`
                  : `${blk.durationMs}ms`}
              </span>
            </>
          )}
          <button
            type="button"
            className="btn-ghost btn-xs"
            style={{ marginLeft: 'auto', flexShrink: 0 }}
            onClick={onClose}
          >
            <X size={13} />
          </button>
        </div>

        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 6,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
            {detail && !detail.outputEvicted && !detail.altScreen && (
              <span className="mini-tag" style={{ whiteSpace: 'nowrap' }}>
                {t('block.lensExactCapture')}
              </span>
            )}
            {table && (
              <span className="mini-tag" style={{ whiteSpace: 'nowrap' }}>
                {table.rows.length} {t('block.lensRows')}
              </span>
            )}
            {table && table.anomalyRowCount > 0 && (
              <span className="cluster-badge tone-danger" style={{ whiteSpace: 'nowrap' }}>
                <AlertTriangle size={11} />
                {table.anomalyRowCount} {t('block.lensAnomalies')}
              </span>
            )}
          </div>

          <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 4 }}>
            {blk && onFaultHandoff && (
              <button
                type="button"
                className="btn-secondary btn-xs"
                onClick={() => onFaultHandoff(blk.id)}
              >
                <Sparkles size={11} />
                {t('ai.handoffBtn')}
              </button>
            )}
            {blk && onCopyFaultContext && (
              <button
                type="button"
                className="btn-ghost btn-xs"
                title={t('ai.copyFaultContext')}
                onClick={() => onCopyFaultContext(blk.id)}
              >
                <Copy size={11} />
                {t('ai.copyFaultContext')}
              </button>
            )}
            <button
              type="button"
              className={viewMode === 'table' ? 'btn-primary btn-xs' : 'btn-ghost btn-xs'}
              disabled={!table}
              onClick={() => setViewMode('table')}
            >
              <Table2 size={11} />
              {t('block.lensTabTable')}
            </button>
            <button
              type="button"
              className={viewMode === 'raw' ? 'btn-primary btn-xs' : 'btn-ghost btn-xs'}
              onClick={() => setViewMode('raw')}
            >
              <FileCode2 size={11} />
              {t('block.lensTabRaw')}
            </button>
          </div>
        </div>
      </div>

      {loading ? (
        <div className="muted-text" style={{ padding: 14, fontSize: 12 }}>
          Loading…
        </div>
      ) : !detail ? (
        <div className="muted-text" style={{ padding: 14, fontSize: 12 }}>
          {t('block.outputEvicted')}
        </div>
      ) : (
        <>
          {detail.altScreen && (
            <div className="pane-lens-notice">{t('block.lensAltScreenNotice')}</div>
          )}
          {detail.outputTruncated && (
            <div className="pane-lens-notice warn">{t('block.lensTruncatedNotice')}</div>
          )}

          <div className="pane-lens-toolbar">
            {viewMode === 'table' && table ? (
              <>
                <div className="pane-lens-search">
                  <Search size={12} />
                  <input
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder={t('block.lensSearchPlaceholder')}
                  />
                </div>
                {table.anomalyRowCount > 0 && (
                  <label className="cluster-check" style={{ fontSize: 11.5 }}>
                    <input
                      type="checkbox"
                      checked={anomaliesOnly}
                      onChange={(e) => setAnomaliesOnly(e.target.checked)}
                    />
                    <span>
                      {t('block.lensAnomaliesOnly')} ({table.anomalyRowCount})
                    </span>
                  </label>
                )}
                <div style={{ display: 'flex', gap: 4, marginLeft: 'auto' }}>
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    onClick={() => void handleCopyCsv()}
                  >
                    <Copy size={11} />
                    {t('block.lensCopyCsv')}
                  </button>
                  <button
                    type="button"
                    className="btn-ghost btn-xs"
                    onClick={() => void handleCopyRaw()}
                  >
                    {t('block.copyOutput')}
                  </button>
                </div>
              </>
            ) : (
              <div style={{ display: 'flex', gap: 4, marginLeft: 'auto' }}>
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => void handleCopyRaw()}
                >
                  <Copy size={11} />
                  {t('block.copyOutput')}
                </button>
                <button type="button" className="btn-ghost btn-xs" onClick={handleExportTxt}>
                  <Download size={11} />
                  {t('block.exportOutput')}
                </button>
              </div>
            )}
          </div>

          <div className="pane-lens-body">
            {viewMode === 'table' && table ? (
              filteredRows.length === 0 ? (
                <div className="muted-text" style={{ padding: 12, fontSize: 12 }}>
                  {t('block.lensNoRows')}
                </div>
              ) : (
                <div className="cluster-table-wrap" style={{ border: 'none', borderRadius: 0 }}>
                  <table className="cluster-table">
                    <thead>
                      <tr>
                        {table.columns.map((col, idx) => (
                          <th
                            key={col.key}
                            className={col.numeric ? 'num' : undefined}
                            style={{ cursor: 'pointer', userSelect: 'none' }}
                            onClick={() => handleSort(idx)}
                          >
                            {col.label}
                            {sortColIdx === idx ? (sortDir === 'asc' ? ' ↑' : ' ↓') : ''}
                          </th>
                        ))}
                        {table.anomalyRowCount > 0 && <th>{t('block.lensAnomalies')}</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {filteredRows.map((row, rIdx) => (
                        <tr
                          key={rIdx}
                          className={
                            row.severity === 'danger'
                              ? 'row-tone-danger'
                              : row.severity === 'warn'
                                ? 'row-tone-warn'
                                : undefined
                          }
                        >
                          {row.cells.map((cell, cIdx) => (
                            <td
                              key={cIdx}
                              className={table.columns[cIdx]?.numeric ? 'num mono-xs' : 'mono-xs'}
                              style={{ wordBreak: 'break-word' }}
                            >
                              {cell}
                            </td>
                          ))}
                          {table.anomalyRowCount > 0 && (
                            <td style={{ fontSize: 11.5 }}>
                              {row.anomalyReason ? (
                                <span
                                  className={`cluster-badge ${
                                    row.severity === 'danger' ? 'tone-danger' : 'tone-warn'
                                  }`}
                                >
                                  {row.anomalyReason}
                                </span>
                              ) : (
                                <span className="muted-text">—</span>
                              )}
                            </td>
                          )}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            ) : detail.outputEvicted && !fallbackRawText ? (
              <div className="muted-text" style={{ padding: 12, fontSize: 12 }}>
                {t('block.outputEvicted')}
              </div>
            ) : (
              <pre className="mono-xs pane-lens-raw">{rawText || '(empty)'}</pre>
            )}
          </div>
        </>
      )}
    </div>
  );
};
