import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Copy,
  Download,
  FileCode2,
  FileDiff,
  FileText,
  GitFork,
  Search,
  Sparkles,
  Table2,
  X,
} from 'lucide-react';
import type { CommandBlockDetail } from '../types';
import type { I18nKey } from '../lib/i18n';
import { filterAndSortStructuredRows } from '../lib/clusterHelpers';
import { buildSinglePaneLensCsvFallback, getLensDisplayTitle } from '../lib/commandBlocks';
import { detectRichOutputFormat } from '../lib/richOutput';
import { clipboardWriteText, exportCommandBlockCsv, exportTextFile } from '../lib/ipc';
import { RichDiffViewer } from './RichDiffViewer';
import { SafeMarkdownView } from './SafeMarkdownView';
import { MermaidDiagram } from './MermaidDiagram';
import { Drawer } from './ui/Dialog';
import type { AnimationPhase } from '../lib/useAnimatedPresence';
import { IconButton } from './ui/Controls';

interface CommandLensCardProps {
  open?: boolean;
  phase?: AnimationPhase;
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
  open = true,
  phase,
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
  const table = detail?.structured ?? null;

  const rawText = useMemo(() => {
    if (detail?.capturedOutput !== undefined && detail?.capturedOutput !== null) {
      return detail.capturedOutput;
    }
    return fallbackRawText ?? '';
  }, [detail?.capturedOutput, fallbackRawText]);

  const richDetect = useMemo(
    () => detectRichOutputFormat(detail?.block.command ?? '', rawText),
    [detail?.block.command, rawText],
  );
  const canDiff = richDetect.hasDiff || table?.lens === 'git_diff';
  const canMarkdown = richDetect.hasMarkdown;
  const canMermaid = richDetect.standaloneMermaid;

  type CardViewMode = 'table' | 'diff' | 'markdown' | 'mermaid' | 'raw';
  const computeDefaultMode = (): CardViewMode => {
    if (canDiff) return 'diff';
    if (table) return 'table';
    if (canMermaid) return 'mermaid';
    if (canMarkdown) return 'markdown';
    return 'raw';
  };

  const [viewMode, setViewMode] = useState<CardViewMode>(computeDefaultMode);
  const [search, setSearch] = useState('');
  const [anomaliesOnly, setAnomaliesOnly] = useState(false);
  const [sortColIdx, setSortColIdx] = useState<number | null>(null);
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');

  useEffect(() => {
    setViewMode(
      canDiff
        ? 'diff'
        : table
          ? 'table'
          : canMermaid
            ? 'mermaid'
            : canMarkdown
              ? 'markdown'
              : 'raw',
    );
    setSearch('');
    setAnomaliesOnly(false);
    setSortColIdx(null);
    setSortDir('asc');
  }, [detail?.block.id, table, canDiff, canMarkdown, canMermaid]);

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
    <Drawer
      open={open}
      externalPhase={phase}
      onClose={onClose}
      modal={false}
      ariaLabel={lensTitle}
      className={`pane-blocks-drawer pane-lens-drawer anim-drawer${phase ? ` is-${phase}` : ''}`}
    >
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
          <IconButton
            label={t('pane.close')}
            title={t('pane.close')}
            className="btn-ghost btn-xs"
            style={{ marginLeft: 'auto', flexShrink: 0 }}
            onClick={onClose}
          >
            <X size={13} />
          </IconButton>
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
            {canDiff && (
              <button
                type="button"
                className={viewMode === 'diff' ? 'btn-primary btn-xs' : 'btn-ghost btn-xs'}
                onClick={() => setViewMode('diff')}
              >
                <FileDiff size={11} />
                {t('rich.tabDiff')}
              </button>
            )}
            {canMermaid && (
              <button
                type="button"
                className={viewMode === 'mermaid' ? 'btn-primary btn-xs' : 'btn-ghost btn-xs'}
                onClick={() => setViewMode('mermaid')}
              >
                <GitFork size={11} />
                {t('rich.tabMermaid')}
              </button>
            )}
            {canMarkdown && (
              <button
                type="button"
                className={viewMode === 'markdown' ? 'btn-primary btn-xs' : 'btn-ghost btn-xs'}
                onClick={() => setViewMode('markdown')}
              >
                <FileText size={11} />
                {t('rich.tabMarkdown')}
              </button>
            )}
            {table && (
              <button
                type="button"
                className={viewMode === 'table' ? 'btn-primary btn-xs' : 'btn-ghost btn-xs'}
                onClick={() => setViewMode('table')}
              >
                <Table2 size={11} />
                {t('block.lensTabTable')}
              </button>
            )}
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
            {viewMode === 'diff' && canDiff ? (
              <RichDiffViewer diffText={rawText} t={t} />
            ) : viewMode === 'mermaid' && canMermaid ? (
              <div style={{ padding: 10 }}>
                <MermaidDiagram code={rawText} t={t} onNotify={onNotify} />
              </div>
            ) : viewMode === 'markdown' && canMarkdown ? (
              <div style={{ padding: '10px 12px' }}>
                <SafeMarkdownView markdown={rawText} t={t} onNotify={onNotify} />
              </div>
            ) : viewMode === 'table' && table ? (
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
                            aria-sort={
                              sortColIdx === idx
                                ? sortDir === 'asc'
                                  ? 'ascending'
                                  : 'descending'
                                : 'none'
                            }
                          >
                            <button
                              type="button"
                              className="th-sort-btn"
                              onClick={() => handleSort(idx)}
                            >
                              <span>{col.label}</span>
                              {sortColIdx === idx && (
                                <span aria-hidden="true">{sortDir === 'asc' ? '↑' : '↓'}</span>
                              )}
                            </button>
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
    </Drawer>
  );
};
